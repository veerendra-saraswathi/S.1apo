// Package pki is S.1apo's development certificate authority and the TLS
// settings every connection uses.
//
// One CA signs three kinds of certificate. The kind is the certificate's
// single Organizational Unit, and the name is its Common Name:
//
//	server    the hub and the registry: TLS server, with DNS names
//	node      one agent: TLS client; the hub takes the node id from the CN
//	operator  a person or tool that changes desired state: TLS client
//
// The hub authorizes by kind and name from a verified certificate only, so a
// node can report only for itself and only an operator can change what a
// node should run. TLS 1.3 only.
//
// This CA is for development: its key is a file. A deployment would keep the
// CA offline and issue from it at enrolment.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	KindServer   = "server"
	KindNode     = "node"
	KindOperator = "operator"
)

var reName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// Init creates a CA in dir (ca.pem, ca.key). It refuses to replace one.
func Init(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil {
		return fmt.Errorf("pki: %s already holds a CA", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "S.1apo development CA", Organization: []string{"S.1apo"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	return write(dir, "ca", der, key)
}

// Issue signs a certificate of kind for name, writing <name>.pem and
// <name>.key in dir. A server certificate is valid for dnsNames (and
// localhost); a client certificate has none.
func Issue(dir, kind, name string, dnsNames ...string) error {
	if !reName.MatchString(name) || name == "ca" {
		return fmt.Errorf("pki: name %q: lowercase letters, digits, dots and hyphens", name)
	}
	ca, caKey, err := loadCA(dir)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{kind}, Organization: []string{"S.1apo"}},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	switch kind {
	case KindServer:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = append([]string{"localhost"}, dnsNames...)
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	case KindNode, KindOperator:
		if len(dnsNames) > 0 {
			return errors.New("pki: a client certificate has no DNS names")
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return fmt.Errorf("pki: kind %q: server, node or operator", kind)
	}
	if _, err := os.Stat(filepath.Join(dir, name+".key")); err == nil {
		return fmt.Errorf("pki: %s already issued", name)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	return write(dir, name, der, key)
}

// Identity is who a verified client certificate names.
type Identity struct{ Kind, Name string }

func (i Identity) String() string { return i.Kind + ":" + i.Name }

// IdentityOf reads kind and name from a verified peer certificate.
func IdentityOf(state *tls.ConnectionState) (Identity, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return Identity{}, errors.New("pki: no verified client certificate")
	}
	c := state.VerifiedChains[0][0]
	if len(c.Subject.OrganizationalUnit) != 1 || !reName.MatchString(c.Subject.CommonName) {
		return Identity{}, errors.New("pki: certificate has no single kind or a bad name")
	}
	return Identity{Kind: c.Subject.OrganizationalUnit[0], Name: c.Subject.CommonName}, nil
}

// ServerTLS requires a client certificate from the CA.
func ServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pool, err := Pool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}, nil
}

// ClientTLS trusts only the CA and presents certFile, if given.
func ClientTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	pool, err := Pool(caFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// Pool holds the CA certificate in caFile.
func Pool(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("pki: no certificate in %s", caFile)
	}
	return pool, nil
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, nil, fmt.Errorf("pki: no CA in %s (run pki init): %w", dir, err)
	}
	kb, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, nil, err
	}
	cBlock, _ := pem.Decode(cb)
	kBlock, _ := pem.Decode(kb)
	if cBlock == nil || kBlock == nil {
		return nil, nil, errors.New("pki: CA files are not PEM")
	}
	ca, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return ca, key, nil
}

func write(dir, name string, der []byte, key *ecdsa.PrivateKey) error {
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

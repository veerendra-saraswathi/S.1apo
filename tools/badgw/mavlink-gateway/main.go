// A deliberately bad mavlink-gateway, for showing a rollback (make d4-demo).
// It takes the real gateway's flags and ignores them. Built with
// -ldflags "-X main.mode=crash" it exits a second after starting; with
// "-X main.mode=deaf" it runs but never serves -status-addr, so its health
// check never answers. It is not S1.a's gateway and never publishes anything.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var mode = "crash"

func main() {
	fmt.Printf("bad gateway (%s) starting\n", mode)
	if mode == "crash" {
		time.Sleep(time.Second)
		fmt.Println("bad gateway: panic: nil map write (simulated)")
		os.Exit(2)
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, os.Interrupt)
	<-c
}

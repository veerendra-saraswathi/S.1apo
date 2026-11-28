// daemon is the program the agent tests install: it records its version in
// the file named by its first argument, then runs until SIGTERM. Version
// "crash" exits at once.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 {
		os.WriteFile(os.Args[1], []byte(version), 0o644)
	}
	fmt.Println("daemon", version, "up")
	if version == "crash" {
		os.Exit(3)
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, os.Interrupt)
	<-c
	fmt.Println("daemon", version, "stopping")
}

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/vibealab/uscp/pkg/transfer"
)

func main() {
	port := flag.Int("port", 9001, "UDP port to listen on")
	rootDir := flag.String("rootdir", "./uscp_root", "Root directory for file storage")
	authType := flag.String("auth", "rsa", "Authentication/encryption type (rsa)")
	authArgs := flag.String("authargs", "", "Additional arguments for auth type")
	flag.Parse()

	fmt.Println("========================================")
	fmt.Println("  USCP Server (UDP Secure Copy Protocol)")
	fmt.Println("========================================")
	fmt.Printf("Port:      %d\n", *port)
	fmt.Printf("Root Dir:  %s\n", *rootDir)
	fmt.Printf("Auth Type: %s\n", *authType)
	fmt.Println("========================================")

	server, err := transfer.NewServer(*port, *rootDir, *authType, *authArgs)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	// Handle shutdown gracefully
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Println("\nShutting down server...")
		server.Stop()
		os.Exit(0)
	}()

	if err := server.Start(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

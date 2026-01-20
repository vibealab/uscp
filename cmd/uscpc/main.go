package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"

	"github.com/vibealab/uscp/pkg/transfer"
)

func usage() {
	fmt.Println(`USCP Client - UDP Secure Copy Protocol

Usage:
  uscpc [options] <source> <destination>

Examples:
  # Download file from server
  uscpc 192.168.1.101:9001:/subfolder/file /tmp/file

  # Download directory recursively
  uscpc -r 192.168.1.101:9001:/folder /tmp/folder

  # Upload file to server
  uscpc /tmp/file 192.168.1.101:9001:/file

  # Upload directory recursively
  uscpc -r /tmp/folder 192.168.1.101:9001:/folder

Options:`)
	flag.PrintDefaults()
}

func main() {
	recursive := flag.Bool("r", false, "Recursive copy for directories")
	authType := flag.String("auth", "rsa", "Authentication/encryption type")
	authArgs := flag.String("authargs", "", "Additional arguments for auth type")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) != 2 {
		usage()
		os.Exit(1)
	}

	source := args[0]
	dest := args[1]

	// Parse remote path format: host:port:/path
	remotePattern := regexp.MustCompile(`^([^:]+):(\d+):(.+)$`)

	sourceMatch := remotePattern.FindStringSubmatch(source)
	destMatch := remotePattern.FindStringSubmatch(dest)

	var isUpload bool
	var serverAddr, remotePath, localPath string

	if sourceMatch != nil && destMatch == nil {
		// Download: remote -> local
		isUpload = false
		serverAddr = fmt.Sprintf("%s:%s", sourceMatch[1], sourceMatch[2])
		remotePath = sourceMatch[3]
		localPath = dest
	} else if destMatch != nil && sourceMatch == nil {
		// Upload: local -> remote
		isUpload = true
		serverAddr = fmt.Sprintf("%s:%s", destMatch[1], destMatch[2])
		remotePath = destMatch[3]
		localPath = source
	} else {
		fmt.Println("Error: Invalid source/destination format")
		fmt.Println("Use format: host:port:/path for remote locations")
		os.Exit(1)
	}

	// Normalize remote path
	if !strings.HasPrefix(remotePath, "/") {
		remotePath = "/" + remotePath
	}

	fmt.Printf("Server: %s\n", serverAddr)
	fmt.Printf("Mode: %s\n", map[bool]string{true: "Upload", false: "Download"}[isUpload])
	fmt.Printf("Local: %s\n", localPath)
	fmt.Printf("Remote: %s\n", remotePath)
	fmt.Printf("Recursive: %v\n", *recursive)
	fmt.Println("---")

	// Create client
	client, err := transfer.NewClient(serverAddr, *authType, *authArgs)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	// Connect and handshake
	fmt.Println("Connecting to server...")
	if err := client.Connect(); err != nil {
		log.Fatalf("Failed to connect: %v", err)
	}
	fmt.Println("Connected and handshake complete!")
	fmt.Println("---")

	if isUpload {
		if err := client.Upload(localPath, remotePath, *recursive); err != nil {
			log.Fatalf("Upload failed: %v", err)
		}
	} else {
		if err := client.Download(remotePath, localPath, *recursive); err != nil {
			log.Fatalf("Download failed: %v", err)
		}
	}
}

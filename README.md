# uscp
UDP based secure file copy tool via claude 4.5 32k thinking

## Building and Usage

```bash
# Build
make build

# Or manually
go build -o bin/uscpd ./cmd/uscpd
go build -o bin/uscpc ./cmd/uscpc

# Start server
./bin/uscpd -port 9001 -rootdir /path/to/storage

# Upload file
./bin/uscpc /local/file.txt 192.168.1.100:9001:/remote/file.txt

# Download file
./bin/uscpc 192.168.1.100:9001:/remote/file.txt /local/file.txt

# Upload directory recursively
./bin/uscpc -r /local/folder 192.168.1.100:9001:/remote/folder

# Download directory recursively
./bin/uscpc -r 192.168.1.100:9001:/remote/folder /local/folder
```

## Key Features

- Extensible Encryption Interface: Add new encryption methods by implementing the Encryptor interface
- Hybrid Encryption: RSA + AES-256-GCM for efficient secure transfer
- Session-based Security: Each client gets a unique encrypted session
- Checksum Verification: SHA-256 verification for file integrity
- Recursive Operations: Support for directory upload/download
- Path Safety: Prevents path traversal attacks

## Adding New Encryption Types

To add a new encryption type (e.g., ECC):

```go
// pkg/crypto/ecc.go
package crypto

type ECCEncryptor struct {
    // ... fields
}

func NewECCEncryptor(args string) (*ECCEncryptor, error) {
    // Implementation
}

// Implement all Encryptor interface methods...

// Then update NewEncryptor in interface.go:
func NewEncryptor(authType string, authArgs string) (Encryptor, error) {
    switch authType {
    case "rsa", "":
        return NewRSAEncryptor(2048)
    case "ecc":
        return NewECCEncryptor(authArgs)
    // ...
    }
}
```

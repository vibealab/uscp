package crypto

import (
	"fmt"
)

// Encryptor defines the interface for encryption providers
// This allows easy extension for different encryption methods
type Encryptor interface {
	// Name returns the name of the encryption method
	Name() string

	// GenerateKeyPair generates a new key pair (for server)
	GenerateKeyPair() error

	// GetPublicKey returns the public key in PEM format
	GetPublicKey() ([]byte, error)

	// GetPrivateKey returns the private key in PEM format
	GetPrivateKey() ([]byte, error)

	// LoadPublicKey loads a public key from PEM data (for client)
	LoadPublicKey(pemData []byte) error

	// LoadPrivateKey loads a private key from PEM data (for server)
	LoadPrivateKey(pemData []byte) error

	// Encrypt encrypts data using the public key (hybrid encryption for large data)
	Encrypt(plaintext []byte) ([]byte, error)

	// Decrypt decrypts data using the private key
	Decrypt(ciphertext []byte) ([]byte, error)

	// EncryptSymmetric encrypts data with a symmetric key derived from handshake
	EncryptSymmetric(plaintext []byte) ([]byte, error)

	// DecryptSymmetric decrypts data with a symmetric key
	DecryptSymmetric(ciphertext []byte) ([]byte, error)

	// SetSessionKey sets the symmetric session key for bulk encryption
	SetSessionKey(key []byte) error

	// GenerateSessionKey generates a new random session key
	GenerateSessionKey() ([]byte, error)
}

// EncryptorFactory creates encryptors based on auth type
type EncryptorFactory struct{}

// NewEncryptor creates a new encryptor based on the auth type
func NewEncryptor(authType string, authArgs string) (Encryptor, error) {
	switch authType {
	case "rsa", "":
		keySize := 2048 // default
		if authArgs != "" {
			_, err := fmt.Sscanf(authArgs, "keysize=%d", &keySize)
			if err != nil {
				keySize = 2048
			}
		}
		return NewRSAEncryptor(keySize)
	// Future: add more encryption types here
	// case "ecc":
	//     return NewECCEncryptor(authArgs)
	// case "aes":
	//     return NewAESEncryptor(authArgs)
	default:
		return nil, fmt.Errorf("unknown auth type: %s", authType)
	}
}

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// RSAEncryptor implements Encryptor interface using RSA + AES hybrid encryption
type RSAEncryptor struct {
	keySize    int
	publicKey  *rsa.PublicKey
	privateKey *rsa.PrivateKey
	sessionKey []byte // AES-256 key for symmetric encryption
}

// NewRSAEncryptor creates a new RSA encryptor
func NewRSAEncryptor(keySize int) (*RSAEncryptor, error) {
	if keySize < 2048 {
		keySize = 2048
	}
	return &RSAEncryptor{
		keySize: keySize,
	}, nil
}

func (r *RSAEncryptor) Name() string {
	return "rsa"
}

func (r *RSAEncryptor) GenerateKeyPair() error {
	privateKey, err := rsa.GenerateKey(rand.Reader, r.keySize)
	if err != nil {
		return fmt.Errorf("failed to generate RSA key: %w", err)
	}
	r.privateKey = privateKey
	r.publicKey = &privateKey.PublicKey
	return nil
}

func (r *RSAEncryptor) GetPublicKey() ([]byte, error) {
	if r.publicKey == nil {
		return nil, errors.New("public key not initialized")
	}
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(r.publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	pemBlock := &pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubKeyBytes,
	}
	return pem.EncodeToMemory(pemBlock), nil
}

func (r *RSAEncryptor) GetPrivateKey() ([]byte, error) {
	if r.privateKey == nil {
		return nil, errors.New("private key not initialized")
	}
	privKeyBytes := x509.MarshalPKCS1PrivateKey(r.privateKey)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privKeyBytes,
	}
	return pem.EncodeToMemory(pemBlock), nil
}

func (r *RSAEncryptor) LoadPublicKey(pemData []byte) error {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return errors.New("failed to decode PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return errors.New("not an RSA public key")
	}
	r.publicKey = rsaPub
	return nil
}

func (r *RSAEncryptor) LoadPrivateKey(pemData []byte) error {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return errors.New("failed to decode PEM block")
	}
	priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse private key: %w", err)
	}
	r.privateKey = priv
	r.publicKey = &priv.PublicKey
	return nil
}

// Encrypt uses RSA-OAEP to encrypt the session key, which is used for AES encryption
func (r *RSAEncryptor) Encrypt(plaintext []byte) ([]byte, error) {
	if r.publicKey == nil {
		return nil, errors.New("public key not loaded")
	}

	// For small data, use RSA directly
	maxLen := r.publicKey.Size() - 2*sha256.Size - 2
	if len(plaintext) <= maxLen {
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, r.publicKey, plaintext, nil)
	}

	// For larger data, use hybrid encryption
	// Generate random AES key
	aesKey := make([]byte, 32) // AES-256
	if _, err := io.ReadFull(rand.Reader, aesKey); err != nil {
		return nil, fmt.Errorf("failed to generate AES key: %w", err)
	}

	// Encrypt AES key with RSA
	encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, r.publicKey, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt AES key: %w", err)
	}

	// Encrypt data with AES-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	encryptedData := gcm.Seal(nonce, nonce, plaintext, nil)

	// Format: [2 bytes key length][encrypted key][encrypted data]
	keyLen := len(encryptedKey)
	result := make([]byte, 2+keyLen+len(encryptedData))
	result[0] = byte(keyLen >> 8)
	result[1] = byte(keyLen)
	copy(result[2:], encryptedKey)
	copy(result[2+keyLen:], encryptedData)

	return result, nil
}

// Decrypt decrypts data encrypted with Encrypt
func (r *RSAEncryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	if r.privateKey == nil {
		return nil, errors.New("private key not loaded")
	}

	// Try direct RSA decryption first (for small data)
	if len(ciphertext) == r.privateKey.Size() {
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.privateKey, ciphertext, nil)
	}

	// Hybrid decryption
	if len(ciphertext) < 2 {
		return nil, errors.New("ciphertext too short")
	}

	keyLen := int(ciphertext[0])<<8 | int(ciphertext[1])
	if len(ciphertext) < 2+keyLen {
		return nil, errors.New("invalid ciphertext format")
	}

	encryptedKey := ciphertext[2 : 2+keyLen]
	encryptedData := ciphertext[2+keyLen:]

	// Decrypt AES key
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, r.privateKey, encryptedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt AES key: %w", err)
	}

	// Decrypt data with AES-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(encryptedData) < nonceSize {
		return nil, errors.New("encrypted data too short")
	}

	nonce, ciphertextData := encryptedData[:nonceSize], encryptedData[nonceSize:]
	return gcm.Open(nil, nonce, ciphertextData, nil)
}

func (r *RSAEncryptor) SetSessionKey(key []byte) error {
	if len(key) != 32 {
		return errors.New("session key must be 32 bytes")
	}
	r.sessionKey = make([]byte, 32)
	copy(r.sessionKey, key)
	return nil
}

func (r *RSAEncryptor) GenerateSessionKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	r.sessionKey = key
	return key, nil
}

func (r *RSAEncryptor) EncryptSymmetric(plaintext []byte) ([]byte, error) {
	if r.sessionKey == nil {
		return nil, errors.New("session key not set")
	}

	block, err := aes.NewCipher(r.sessionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (r *RSAEncryptor) DecryptSymmetric(ciphertext []byte) ([]byte, error) {
	if r.sessionKey == nil {
		return nil, errors.New("session key not set")
	}

	block, err := aes.NewCipher(r.sessionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertextData := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertextData, nil)
}

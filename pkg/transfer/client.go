package transfer

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vibealab/uscp/pkg/crypto"
	"github.com/vibealab/uscp/pkg/protocol"
)

// Client represents a USCP client
type Client struct {
	serverAddr string
	encryptor  crypto.Encryptor
	conn       *net.UDPConn
	sessionID  uint32
	seqNum     uint32
	seqMu      sync.Mutex
	recvChan   chan *protocol.Message
	timeout    time.Duration
}

// NewClient creates a new USCP client
func NewClient(serverAddr string, authType string, authArgs string) (*Client, error) {
	enc, err := crypto.NewEncryptor(authType, authArgs)
	if err != nil {
		return nil, fmt.Errorf("failed to create encryptor: %w", err)
	}

	// Generate random session ID
	sessionIDBytes := make([]byte, 4)
	rand.Read(sessionIDBytes)
	sessionID := uint32(sessionIDBytes[0])<<24 | uint32(sessionIDBytes[1])<<16 |
		uint32(sessionIDBytes[2])<<8 | uint32(sessionIDBytes[3])

	return &Client{
		serverAddr: serverAddr,
		encryptor:  enc,
		sessionID:  sessionID,
		recvChan:   make(chan *protocol.Message, 100),
		timeout:    5 * time.Second,
	}, nil
}

// Connect establishes connection and performs handshake
func (c *Client) Connect() error {
	// Resolve server address
	serverUDPAddr, err := net.ResolveUDPAddr("udp", c.serverAddr)
	if err != nil {
		return fmt.Errorf("failed to resolve address: %w", err)
	}

	// Create UDP connection
	conn, err := net.DialUDP("udp", nil, serverUDPAddr)
	if err != nil {
		return fmt.Errorf("failed to connect: %w", err)
	}
	c.conn = conn

	// Start receive goroutine
	go c.receiveLoop()

	// Get public key
	if err := c.getPublicKey(); err != nil {
		return fmt.Errorf("failed to get public key: %w", err)
	}

	// Perform handshake
	if err := c.handshake(); err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}

	return nil
}

func (c *Client) receiveLoop() {
	buf := make([]byte, 65535)
	for {
		c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := c.conn.Read(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return
		}

		msg, err := protocol.Decode(buf[:n])
		if err != nil {
			continue
		}

		select {
		case c.recvChan <- msg:
		default:
			// Channel full, drop message
		}
	}
}

func (c *Client) getPublicKey() error {
	msg := &protocol.Message{
		Type:      protocol.MsgGetPublicKey,
		SessionID: c.sessionID,
	}

	resp, err := c.sendAndWait(msg, protocol.MsgPublicKey)
	if err != nil {
		return err
	}

	return c.encryptor.LoadPublicKey(resp.Payload)
}

func (c *Client) handshake() error {
	// Generate session key
	sessionKey, err := c.encryptor.GenerateSessionKey()
	if err != nil {
		return fmt.Errorf("failed to generate session key: %w", err)
	}

	// Encrypt session key with server's public key
	encryptedKey, err := c.encryptor.Encrypt(sessionKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt session key: %w", err)
	}

	req := protocol.HandshakeRequest{
		EncryptedSessionKey: encryptedKey,
	}

	payload, err := protocol.EncodePayload(req)
	if err != nil {
		return err
	}

	msg := &protocol.Message{
		Type:      protocol.MsgHandshake,
		SessionID: c.sessionID,
		Payload:   payload,
	}

	_, err = c.sendAndWait(msg, protocol.MsgHandshakeAck)
	return err
}

func (c *Client) nextSeq() uint32 {
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	c.seqNum++
	return c.seqNum
}

func (c *Client) sendAndWait(msg *protocol.Message, expectedType uint8) (*protocol.Message, error) {
	data, err := msg.Encode()
	if err != nil {
		return nil, err
	}

	// Retry logic
	for retry := 0; retry < 3; retry++ {
		c.conn.Write(data)

		// Wait for response
		timer := time.NewTimer(c.timeout)
		select {
		case resp := <-c.recvChan:
			timer.Stop()
			if resp.Type == protocol.MsgError {
				var errMsg protocol.ErrorMsg
				protocol.DecodePayload(resp.Payload, &errMsg)
				return nil, fmt.Errorf("server error: %s", errMsg.Message)
			}
			if resp.Type == expectedType {
				return resp, nil
			}
		case <-timer.C:
			continue
		}
	}

	return nil, fmt.Errorf("timeout waiting for response")
}

func (c *Client) sendMessage(msg *protocol.Message) error {
	data, err := msg.Encode()
	if err != nil {
		return err
	}
	_, err = c.conn.Write(data)
	return err
}

// Upload uploads a file or directory to the server
func (c *Client) Upload(localPath, remotePath string, recursive bool) error {
	info, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("failed to stat local path: %w", err)
	}

	if info.IsDir() {
		if !recursive {
			return fmt.Errorf("use -r flag to upload directories")
		}
		return c.uploadDirectory(localPath, remotePath)
	}

	return c.uploadFile(localPath, remotePath)
}

func (c *Client) uploadFile(localPath, remotePath string) error {
	file, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	info, _ := file.Stat()
	size := info.Size()

	// Calculate checksum
	hash := sha256.New()
	io.Copy(hash, file)
	checksum := hash.Sum(nil)
	file.Seek(0, 0)

	totalParts := uint32((size + protocol.ChunkSize - 1) / protocol.ChunkSize)
	if totalParts == 0 {
		totalParts = 1
	}

	// Send upload request
	req := protocol.UploadRequest{
		Path:       remotePath,
		Size:       size,
		Mode:       uint32(info.Mode()),
		TotalParts: totalParts,
		Checksum:   checksum,
	}

	payload, _ := protocol.EncodePayload(req)
	encrypted, _ := c.encryptor.EncryptSymmetric(payload)

	msg := &protocol.Message{
		Type:      protocol.MsgUploadRequest,
		SessionID: c.sessionID,
		SeqNum:    c.nextSeq(),
		Payload:   encrypted,
	}

	_, err = c.sendAndWait(msg, protocol.MsgUploadAck)
	if err != nil {
		return fmt.Errorf("upload request failed: %w", err)
	}

	// Send chunks
	buf := make([]byte, protocol.ChunkSize)
	for partNum := uint32(0); partNum < totalParts; partNum++ {
		n, err := file.Read(buf)
		if err != nil && err != io.EOF {
			return fmt.Errorf("read error: %w", err)
		}

		chunk := protocol.ChunkData{
			PartNum: partNum,
			Data:    buf[:n],
		}

		chunkPayload, _ := protocol.EncodePayload(chunk)
		encryptedChunk, _ := c.encryptor.EncryptSymmetric(chunkPayload)

		chunkMsg := &protocol.Message{
			Type:      protocol.MsgUploadChunk,
			SessionID: c.sessionID,
			SeqNum:    partNum,
			Payload:   encryptedChunk,
		}

		_, err = c.sendAndWait(chunkMsg, protocol.MsgUploadChunkAck)
		if err != nil {
			return fmt.Errorf("chunk %d upload failed: %w", partNum, err)
		}

		// Progress
		progress := float64(partNum+1) / float64(totalParts) * 100
		fmt.Printf("\rUploading %s: %.1f%%", filepath.Base(localPath), progress)
	}

	// Send completion
	completePath, _ := c.encryptor.EncryptSymmetric([]byte(remotePath))
	completeMsg := &protocol.Message{
		Type:      protocol.MsgUploadComplete,
		SessionID: c.sessionID,
		Payload:   completePath,
	}

	_, err = c.sendAndWait(completeMsg, protocol.MsgUploadChunkAck)
	if err != nil {
		return fmt.Errorf("upload completion failed: %w", err)
	}

	fmt.Println("\nUpload complete!")
	return nil
}

func (c *Client) uploadDirectory(localPath, remotePath string) error {
	return filepath.Walk(localPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, _ := filepath.Rel(localPath, path)
		targetPath := filepath.Join(remotePath, relPath)
		targetPath = strings.ReplaceAll(targetPath, "\\", "/")

		if info.IsDir() {
			return nil // Directories are created implicitly
		}

		fmt.Printf("Uploading: %s -> %s\n", path, targetPath)
		return c.uploadFile(path, targetPath)
	})
}

// Download downloads a file or directory from the server
func (c *Client) Download(remotePath, localPath string, recursive bool) error {
	// Request download
	req := protocol.DownloadRequest{
		Path:      remotePath,
		Recursive: recursive,
	}

	payload, _ := protocol.EncodePayload(req)
	encrypted, _ := c.encryptor.EncryptSymmetric(payload)

	msg := &protocol.Message{
		Type:      protocol.MsgDownloadRequest,
		SessionID: c.sessionID,
		SeqNum:    c.nextSeq(),
		Payload:   encrypted,
	}

	c.sendMessage(msg)

	// Wait for response
	for {
		timer := time.NewTimer(c.timeout)
		select {
		case resp := <-c.recvChan:
			timer.Stop()

			switch resp.Type {
			case protocol.MsgError:
				var errMsg protocol.ErrorMsg
				protocol.DecodePayload(resp.Payload, &errMsg)
				return fmt.Errorf("server error: %s", errMsg.Message)

			case protocol.MsgDownloadInfo:
				return c.receiveFile(resp, localPath)

			case protocol.MsgListDirResponse:
				if !recursive {
					return fmt.Errorf("target is a directory, use -r flag")
				}
				return c.downloadDirectory(resp, remotePath, localPath)
			}

		case <-timer.C:
			return fmt.Errorf("timeout waiting for download response")
		}
	}
}

func (c *Client) receiveFile(infoMsg *protocol.Message, localPath string) error {
	decrypted, err := c.encryptor.DecryptSymmetric(infoMsg.Payload)
	if err != nil {
		return fmt.Errorf("failed to decrypt download info: %w", err)
	}

	var dlInfo protocol.DownloadInfo
	if err := protocol.DecodePayload(decrypted, &dlInfo); err != nil {
		return fmt.Errorf("failed to decode download info: %w", err)
	}

	// Create parent directory
	if err := os.MkdirAll(filepath.Dir(localPath), 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	// Create file
	file, err := os.Create(localPath)
	if err != nil {
		return fmt.Errorf("failed to create file: %w", err)
	}
	defer file.Close()

	// Receive chunks
	receivedParts := make(map[uint32][]byte)
	hash := sha256.New()

	for {
		timer := time.NewTimer(c.timeout)
		select {
		case msg := <-c.recvChan:
			timer.Stop()

			switch msg.Type {
			case protocol.MsgDownloadChunk:
				chunkDecrypted, err := c.encryptor.DecryptSymmetric(msg.Payload)
				if err != nil {
					continue
				}

				var chunk protocol.ChunkData
				if err := protocol.DecodePayload(chunkDecrypted, &chunk); err != nil {
					continue
				}

				receivedParts[chunk.PartNum] = chunk.Data

				progress := float64(len(receivedParts)) / float64(dlInfo.TotalParts) * 100
				fmt.Printf("\rDownloading %s: %.1f%%", filepath.Base(localPath), progress)

			case protocol.MsgDownloadComplete:
				// Write all parts in order
				for i := uint32(0); i < dlInfo.TotalParts; i++ {
					data, exists := receivedParts[i]
					if !exists {
						return fmt.Errorf("missing part %d", i)
					}
					file.Write(data)
					hash.Write(data)
				}

				// Verify checksum
				if len(dlInfo.Checksum) > 0 {
					computed := hash.Sum(nil)
					for i := range computed {
						if i >= len(dlInfo.Checksum) || computed[i] != dlInfo.Checksum[i] {
							os.Remove(localPath)
							return fmt.Errorf("checksum verification failed")
						}
					}
				}

				fmt.Println("\nDownload complete!")
				return nil
			}

		case <-timer.C:
			if len(receivedParts) == int(dlInfo.TotalParts) {
				// Got all parts, just missed completion message
				for i := uint32(0); i < dlInfo.TotalParts; i++ {
					file.Write(receivedParts[i])
				}
				fmt.Println("\nDownload complete!")
				return nil
			}
			return fmt.Errorf("timeout receiving file")
		}
	}
}

func (c *Client) downloadDirectory(listMsg *protocol.Message, remotePath, localPath string) error {
	decrypted, err := c.encryptor.DecryptSymmetric(listMsg.Payload)
	if err != nil {
		return fmt.Errorf("failed to decrypt directory listing: %w", err)
	}

	var listing protocol.ListDirResponse
	if err := protocol.DecodePayload(decrypted, &listing); err != nil {
		return fmt.Errorf("failed to decode directory listing: %w", err)
	}

	// Create local directory
	if err := os.MkdirAll(localPath, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	// Download each entry
	for _, entry := range listing.Entries {
		remoteEntryPath := filepath.Join(remotePath, entry.Name)
		remoteEntryPath = strings.ReplaceAll(remoteEntryPath, "\\", "/")
		localEntryPath := filepath.Join(localPath, entry.Name)

		if entry.IsDir {
			if err := c.Download(remoteEntryPath, localEntryPath, true); err != nil {
				log.Printf("Warning: failed to download %s: %v", remoteEntryPath, err)
			}
		} else {
			if err := c.downloadSingleFile(remoteEntryPath, localEntryPath); err != nil {
				log.Printf("Warning: failed to download %s: %v", remoteEntryPath, err)
			}
		}
	}

	return nil
}

func (c *Client) downloadSingleFile(remotePath, localPath string) error {
	req := protocol.DownloadRequest{
		Path:      remotePath,
		Recursive: false,
	}

	payload, _ := protocol.EncodePayload(req)
	encrypted, _ := c.encryptor.EncryptSymmetric(payload)

	msg := &protocol.Message{
		Type:      protocol.MsgDownloadRequest,
		SessionID: c.sessionID,
		SeqNum:    c.nextSeq(),
		Payload:   encrypted,
	}

	c.sendMessage(msg)

	// Wait for download info
	for {
		timer := time.NewTimer(c.timeout)
		select {
		case resp := <-c.recvChan:
			timer.Stop()
			if resp.Type == protocol.MsgDownloadInfo {
				return c.receiveFile(resp, localPath)
			}
			if resp.Type == protocol.MsgError {
				var errMsg protocol.ErrorMsg
				protocol.DecodePayload(resp.Payload, &errMsg)
				return fmt.Errorf("server error: %s", errMsg.Message)
			}
		case <-timer.C:
			return fmt.Errorf("timeout")
		}
	}
}

// Close closes the client connection
func (c *Client) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

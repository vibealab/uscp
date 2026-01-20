package transfer

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/vibealab/uscp/pkg/crypto"
	"github.com/vibealab/uscp/pkg/protocol"
)

// Server represents the USCP server
type Server struct {
	port      int
	rootDir   string
	encryptor crypto.Encryptor
	conn      *net.UDPConn
	sessions  map[uint32]*Session
	sessMu    sync.RWMutex
	running   bool
}

// Session represents a client session
type Session struct {
	ID          uint32
	Addr        *net.UDPAddr
	Encryptor   crypto.Encryptor
	LastActive  time.Time
	mu          sync.Mutex
	uploadState map[string]*UploadState
}

// UploadState tracks an ongoing upload
type UploadState struct {
	Path         string
	Size         int64
	TotalParts   uint32
	ReceivedParts map[uint32][]byte
	Checksum     []byte
}

// NewServer creates a new USCP server
func NewServer(port int, rootDir string, authType string, authArgs string) (*Server, error) {
	enc, err := crypto.NewEncryptor(authType, authArgs)
	if err != nil {
		return nil, fmt.Errorf("failed to create encryptor: %w", err)
	}

	if err := enc.GenerateKeyPair(); err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	// Ensure root directory exists
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create root directory: %w", err)
	}

	return &Server{
		port:      port,
		rootDir:   rootDir,
		encryptor: enc,
		sessions:  make(map[uint32]*Session),
	}, nil
}

// Start starts the server
func (s *Server) Start() error {
	addr := &net.UDPAddr{
		Port: s.port,
		IP:   net.IPv4zero,
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on UDP port %d: %w", s.port, err)
	}
	s.conn = conn
	s.running = true

	log.Printf("USCP server started on port %d", s.port)
	log.Printf("Root directory: %s", s.rootDir)
	log.Printf("Encryption: %s", s.encryptor.Name())

	// Start session cleanup goroutine
	go s.cleanupSessions()

	// Main receive loop
	buf := make([]byte, 65535)
	for s.running {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if s.running {
				log.Printf("Read error: %v", err)
			}
			continue
		}

		go s.handleMessage(buf[:n], remoteAddr)
	}

	return nil
}

// Stop stops the server
func (s *Server) Stop() {
	s.running = false
	if s.conn != nil {
		s.conn.Close()
	}
}

func (s *Server) handleMessage(data []byte, addr *net.UDPAddr) {
	msg, err := protocol.Decode(data)
	if err != nil {
		log.Printf("Failed to decode message from %s: %v", addr, err)
		return
	}

	switch msg.Type {
	case protocol.MsgGetPublicKey:
		s.handleGetPublicKey(msg, addr)
	case protocol.MsgHandshake:
		s.handleHandshake(msg, addr)
	case protocol.MsgUploadRequest:
		s.handleUploadRequest(msg, addr)
	case protocol.MsgUploadChunk:
		s.handleUploadChunk(msg, addr)
	case protocol.MsgUploadComplete:
		s.handleUploadComplete(msg, addr)
	case protocol.MsgDownloadRequest:
		s.handleDownloadRequest(msg, addr)
	case protocol.MsgListDir:
		s.handleListDir(msg, addr)
	case protocol.MsgPing:
		s.handlePing(msg, addr)
	default:
		log.Printf("Unknown message type %d from %s", msg.Type, addr)
	}
}

func (s *Server) handleGetPublicKey(msg *protocol.Message, addr *net.UDPAddr) {
	pubKey, err := s.encryptor.GetPublicKey()
	if err != nil {
		s.sendError(addr, msg.SessionID, "Failed to get public key")
		return
	}

	resp := &protocol.Message{
		Type:      protocol.MsgPublicKey,
		SessionID: msg.SessionID,
		Payload:   pubKey,
	}
	s.sendMessage(resp, addr)
}

func (s *Server) handleHandshake(msg *protocol.Message, addr *net.UDPAddr) {
	var req protocol.HandshakeRequest
	if err := protocol.DecodePayload(msg.Payload, &req); err != nil {
		s.sendError(addr, msg.SessionID, "Invalid handshake request")
		return
	}

	// Decrypt session key using server's private key
	sessionKey, err := s.encryptor.Decrypt(req.EncryptedSessionKey)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Failed to decrypt session key")
		return
	}

	// Create session
	session := &Session{
		ID:          msg.SessionID,
		Addr:        addr,
		LastActive:  time.Now(),
		uploadState: make(map[string]*UploadState),
	}

	// Create encryptor for this session
	sessionEnc, _ := crypto.NewEncryptor(s.encryptor.Name(), "")
	sessionEnc.SetSessionKey(sessionKey)
	session.Encryptor = sessionEnc

	s.sessMu.Lock()
	s.sessions[msg.SessionID] = session
	s.sessMu.Unlock()

	// Send acknowledgment
	resp := &protocol.Message{
		Type:      protocol.MsgHandshakeAck,
		SessionID: msg.SessionID,
		Payload:   []byte("OK"),
	}
	s.sendMessage(resp, addr)

	log.Printf("Session %d established with %s", msg.SessionID, addr)
}

func (s *Server) getSession(sessionID uint32) *Session {
	s.sessMu.RLock()
	defer s.sessMu.RUnlock()
	sess := s.sessions[sessionID]
	if sess != nil {
		sess.LastActive = time.Now()
	}
	return sess
}

func (s *Server) handleUploadRequest(msg *protocol.Message, addr *net.UDPAddr) {
	session := s.getSession(msg.SessionID)
	if session == nil {
		s.sendError(addr, msg.SessionID, "Session not found")
		return
	}

	// Decrypt payload
	decrypted, err := session.Encryptor.DecryptSymmetric(msg.Payload)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Decryption failed")
		return
	}

	var req protocol.UploadRequest
	if err := protocol.DecodePayload(decrypted, &req); err != nil {
		s.sendError(addr, msg.SessionID, "Invalid upload request")
		return
	}

	// Sanitize and validate path
	cleanPath := filepath.Clean(req.Path)
	if filepath.IsAbs(cleanPath) {
		cleanPath = cleanPath[1:]
	}
	fullPath := filepath.Join(s.rootDir, cleanPath)

	// Ensure we're still within root directory
	if !s.isPathSafe(fullPath) {
		s.sendError(addr, msg.SessionID, "Invalid path")
		return
	}

	// Create parent directory
	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		s.sendError(addr, msg.SessionID, "Failed to create directory")
		return
	}

	// Initialize upload state
	session.mu.Lock()
	session.uploadState[cleanPath] = &UploadState{
		Path:          fullPath,
		Size:          req.Size,
		TotalParts:    req.TotalParts,
		ReceivedParts: make(map[uint32][]byte),
		Checksum:      req.Checksum,
	}
	session.mu.Unlock()

	// Send acknowledgment
	resp := &protocol.Message{
		Type:      protocol.MsgUploadAck,
		SessionID: msg.SessionID,
		SeqNum:    msg.SeqNum,
		Payload:   []byte("OK"),
	}
	s.sendMessage(resp, addr)

	log.Printf("Upload started: %s (%d bytes, %d parts)", cleanPath, req.Size, req.TotalParts)
}

func (s *Server) handleUploadChunk(msg *protocol.Message, addr *net.UDPAddr) {
	session := s.getSession(msg.SessionID)
	if session == nil {
		s.sendError(addr, msg.SessionID, "Session not found")
		return
	}

	// Decrypt payload
	decrypted, err := session.Encryptor.DecryptSymmetric(msg.Payload)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Decryption failed")
		return
	}

	var chunk protocol.ChunkData
	if err := protocol.DecodePayload(decrypted, &chunk); err != nil {
		s.sendError(addr, msg.SessionID, "Invalid chunk data")
		return
	}

	// Find upload state (we'll use SeqNum to track which file)
	session.mu.Lock()
	for _, state := range session.uploadState {
		if _, exists := state.ReceivedParts[chunk.PartNum]; !exists {
			state.ReceivedParts[chunk.PartNum] = chunk.Data
			break
		}
	}
	session.mu.Unlock()

	// Send acknowledgment
	resp := &protocol.Message{
		Type:      protocol.MsgUploadChunkAck,
		SessionID: msg.SessionID,
		SeqNum:    chunk.PartNum,
		Payload:   []byte("OK"),
	}
	s.sendMessage(resp, addr)
}

func (s *Server) handleUploadComplete(msg *protocol.Message, addr *net.UDPAddr) {
	session := s.getSession(msg.SessionID)
	if session == nil {
		s.sendError(addr, msg.SessionID, "Session not found")
		return
	}

	// Decrypt payload to get the path
	decrypted, err := session.Encryptor.DecryptSymmetric(msg.Payload)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Decryption failed")
		return
	}

	path := string(decrypted)
	cleanPath := filepath.Clean(path)
	if filepath.IsAbs(cleanPath) {
		cleanPath = cleanPath[1:]
	}

	session.mu.Lock()
	state, exists := session.uploadState[cleanPath]
	if !exists {
		session.mu.Unlock()
		s.sendError(addr, msg.SessionID, "Upload not found")
		return
	}
	delete(session.uploadState, cleanPath)
	session.mu.Unlock()

	// Assemble file from parts
	file, err := os.Create(state.Path)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Failed to create file")
		return
	}
	defer file.Close()

	hash := sha256.New()
	for i := uint32(0); i < state.TotalParts; i++ {
		data, exists := state.ReceivedParts[i]
		if !exists {
			s.sendError(addr, msg.SessionID, fmt.Sprintf("Missing part %d", i))
			os.Remove(state.Path)
			return
		}
		file.Write(data)
		hash.Write(data)
	}

	// Verify checksum
	if len(state.Checksum) > 0 {
		computed := hash.Sum(nil)
		match := true
		for i := range computed {
			if i >= len(state.Checksum) || computed[i] != state.Checksum[i] {
				match = false
				break
			}
		}
		if !match {
			s.sendError(addr, msg.SessionID, "Checksum mismatch")
			os.Remove(state.Path)
			return
		}
	}

	log.Printf("Upload complete: %s", cleanPath)

	// Send acknowledgment
	resp := &protocol.Message{
		Type:      protocol.MsgUploadChunkAck, // Reuse for completion ack
		SessionID: msg.SessionID,
		SeqNum:    0xFFFFFFFF, // Special value for completion
		Payload:   []byte("COMPLETE"),
	}
	s.sendMessage(resp, addr)
}

func (s *Server) handleDownloadRequest(msg *protocol.Message, addr *net.UDPAddr) {
	session := s.getSession(msg.SessionID)
	if session == nil {
		s.sendError(addr, msg.SessionID, "Session not found")
		return
	}

	// Decrypt payload
	decrypted, err := session.Encryptor.DecryptSymmetric(msg.Payload)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Decryption failed")
		return
	}

	var req protocol.DownloadRequest
	if err := protocol.DecodePayload(decrypted, &req); err != nil {
		s.sendError(addr, msg.SessionID, "Invalid download request")
		return
	}

	// Sanitize path
	cleanPath := filepath.Clean(req.Path)
	if filepath.IsAbs(cleanPath) {
		cleanPath = cleanPath[1:]
	}
	fullPath := filepath.Join(s.rootDir, cleanPath)

	if !s.isPathSafe(fullPath) {
		s.sendError(addr, msg.SessionID, "Invalid path")
		return
	}

	// Check if file exists
	info, err := os.Stat(fullPath)
	if err != nil {
		s.sendError(addr, msg.SessionID, "File not found")
		return
	}

	if info.IsDir() {
		// Handle directory - send file list
		s.sendDirectoryListing(session, addr, fullPath, cleanPath)
		return
	}

	// Send file
	s.sendFile(session, addr, fullPath, cleanPath, info)
}

func (s *Server) sendFile(session *Session, addr *net.UDPAddr, fullPath, relativePath string, info os.FileInfo) {
	file, err := os.Open(fullPath)
	if err != nil {
		s.sendError(addr, session.ID, "Failed to open file")
		return
	}
	defer file.Close()

	// Calculate checksum and parts
	hash := sha256.New()
	size, _ := io.Copy(hash, file)
	file.Seek(0, 0)

	totalParts := uint32((size + protocol.ChunkSize - 1) / protocol.ChunkSize)
	if totalParts == 0 {
		totalParts = 1
	}

	// Send download info
	dlInfo := protocol.DownloadInfo{
		Path:       relativePath,
		Size:       size,
		Mode:       uint32(info.Mode()),
		TotalParts: totalParts,
		IsDir:      false,
		Checksum:   hash.Sum(nil),
	}

	payload, _ := protocol.EncodePayload(dlInfo)
	encrypted, _ := session.Encryptor.EncryptSymmetric(payload)

	resp := &protocol.Message{
		Type:      protocol.MsgDownloadInfo,
		SessionID: session.ID,
		Payload:   encrypted,
	}
	s.sendMessage(resp, addr)

	// Wait for client to be ready (simple delay for now)
	time.Sleep(50 * time.Millisecond)

	// Send file chunks
	buf := make([]byte, protocol.ChunkSize)
	for partNum := uint32(0); partNum < totalParts; partNum++ {
		n, err := file.Read(buf)
		if err != nil && err != io.EOF {
			log.Printf("Read error: %v", err)
			return
		}

		chunk := protocol.ChunkData{
			PartNum: partNum,
			Data:    buf[:n],
		}

		chunkPayload, _ := protocol.EncodePayload(chunk)
		encryptedChunk, _ := session.Encryptor.EncryptSymmetric(chunkPayload)

		chunkMsg := &protocol.Message{
			Type:      protocol.MsgDownloadChunk,
			SessionID: session.ID,
			SeqNum:    partNum,
			Payload:   encryptedChunk,
		}
		s.sendMessage(chunkMsg, addr)

		// Simple rate limiting
		time.Sleep(5 * time.Millisecond)
	}

	// Send completion
	completeMsg := &protocol.Message{
		Type:      protocol.MsgDownloadComplete,
		SessionID: session.ID,
		Payload:   []byte(relativePath),
	}
	s.sendMessage(completeMsg, addr)

	log.Printf("Download sent: %s (%d bytes)", relativePath, size)
}

func (s *Server) sendDirectoryListing(session *Session, addr *net.UDPAddr, fullPath, relativePath string) {
	entries, err := os.ReadDir(fullPath)
	if err != nil {
		s.sendError(addr, session.ID, "Failed to read directory")
		return
	}

	var fileInfos []protocol.FileInfo
	for _, entry := range entries {
		info, _ := entry.Info()
		fileInfos = append(fileInfos, protocol.FileInfo{
			Name:    entry.Name(),
			Size:    info.Size(),
			IsDir:   entry.IsDir(),
			Mode:    uint32(info.Mode()),
			ModTime: info.ModTime().Unix(),
		})
	}

	resp := protocol.ListDirResponse{
		Path:    relativePath,
		Entries: fileInfos,
	}

	payload, _ := protocol.EncodePayload(resp)
	encrypted, _ := session.Encryptor.EncryptSymmetric(payload)

	msg := &protocol.Message{
		Type:      protocol.MsgListDirResponse,
		SessionID: session.ID,
		Payload:   encrypted,
	}
	s.sendMessage(msg, addr)
}

func (s *Server) handleListDir(msg *protocol.Message, addr *net.UDPAddr) {
	session := s.getSession(msg.SessionID)
	if session == nil {
		s.sendError(addr, msg.SessionID, "Session not found")
		return
	}

	decrypted, err := session.Encryptor.DecryptSymmetric(msg.Payload)
	if err != nil {
		s.sendError(addr, msg.SessionID, "Decryption failed")
		return
	}

	var req protocol.ListDirRequest
	if err := protocol.DecodePayload(decrypted, &req); err != nil {
		s.sendError(addr, msg.SessionID, "Invalid request")
		return
	}

	cleanPath := filepath.Clean(req.Path)
	if filepath.IsAbs(cleanPath) {
		cleanPath = cleanPath[1:]
	}
	fullPath := filepath.Join(s.rootDir, cleanPath)

	if !s.isPathSafe(fullPath) {
		s.sendError(addr, msg.SessionID, "Invalid path")
		return
	}

	s.sendDirectoryListing(session, addr, fullPath, cleanPath)
}

func (s *Server) handlePing(msg *protocol.Message, addr *net.UDPAddr) {
	resp := &protocol.Message{
		Type:      protocol.MsgPong,
		SessionID: msg.SessionID,
		SeqNum:    msg.SeqNum,
	}
	s.sendMessage(resp, addr)
}

func (s *Server) sendError(addr *net.UDPAddr, sessionID uint32, errMsg string) {
	payload, _ := protocol.EncodePayload(protocol.ErrorMsg{Message: errMsg})
	msg := &protocol.Message{
		Type:      protocol.MsgError,
		SessionID: sessionID,
		Payload:   payload,
	}
	s.sendMessage(msg, addr)
	log.Printf("Error sent to %s: %s", addr, errMsg)
}

func (s *Server) sendMessage(msg *protocol.Message, addr *net.UDPAddr) {
	data, err := msg.Encode()
	if err != nil {
		log.Printf("Failed to encode message: %v", err)
		return
	}
	s.conn.WriteToUDP(data, addr)
}

func (s *Server) isPathSafe(path string) bool {
	absRoot, _ := filepath.Abs(s.rootDir)
	absPath, _ := filepath.Abs(path)
	return len(absPath) >= len(absRoot) && absPath[:len(absRoot)] == absRoot
}

func (s *Server) cleanupSessions() {
	ticker := time.NewTicker(time.Minute)
	for range ticker.C {
		s.sessMu.Lock()
		now := time.Now()
		for id, sess := range s.sessions {
			if now.Sub(sess.LastActive) > 10*time.Minute {
				delete(s.sessions, id)
				log.Printf("Session %d expired", id)
			}
		}
		s.sessMu.Unlock()
	}
}

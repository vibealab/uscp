package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
)

// Message types
const (
	MsgGetPublicKey uint8 = iota + 1
	MsgPublicKey
	MsgHandshake
	MsgHandshakeAck
	MsgUploadRequest
	MsgUploadAck
	MsgUploadChunk
	MsgUploadChunkAck
	MsgUploadComplete
	MsgDownloadRequest
	MsgDownloadInfo
	MsgDownloadChunk
	MsgDownloadChunkAck
	MsgDownloadComplete
	MsgListDir
	MsgListDirResponse
	MsgError
	MsgPing
	MsgPong
)

// ChunkSize is the maximum data per UDP packet (accounting for headers)
const ChunkSize = 1200

// Message represents a protocol message
type Message struct {
	Type      uint8
	SessionID uint32
	SeqNum    uint32
	Payload   []byte
}

// FileInfo represents file metadata
type FileInfo struct {
	Name    string
	Size    int64
	IsDir   bool
	Mode    uint32
	ModTime int64
}

// UploadRequest starts a file upload
type UploadRequest struct {
	Path       string
	Size       int64
	Mode       uint32
	TotalParts uint32
	Checksum   []byte // SHA-256 of original file
}

// DownloadRequest requests a file download
type DownloadRequest struct {
	Path      string
	Recursive bool
}

// DownloadInfo contains file info for download
type DownloadInfo struct {
	Path       string
	Size       int64
	Mode       uint32
	TotalParts uint32
	IsDir      bool
	Checksum   []byte
}

// ChunkData represents a file chunk
type ChunkData struct {
	PartNum uint32
	Data    []byte
}

// ListDirRequest requests directory listing
type ListDirRequest struct {
	Path string
}

// ListDirResponse contains directory entries
type ListDirResponse struct {
	Path    string
	Entries []FileInfo
	Error   string
}

// ErrorMsg represents an error response
type ErrorMsg struct {
	Code    int
	Message string
}

// HandshakeRequest initiates encrypted session
type HandshakeRequest struct {
	EncryptedSessionKey []byte
}

// Encode serializes a message to bytes
func (m *Message) Encode() ([]byte, error) {
	buf := new(bytes.Buffer)

	// Write header
	buf.WriteByte(m.Type)
	binary.Write(buf, binary.BigEndian, m.SessionID)
	binary.Write(buf, binary.BigEndian, m.SeqNum)
	binary.Write(buf, binary.BigEndian, uint32(len(m.Payload)))
	buf.Write(m.Payload)

	return buf.Bytes(), nil
}

// Decode deserializes a message from bytes
func Decode(data []byte) (*Message, error) {
	if len(data) < 13 {
		return nil, fmt.Errorf("message too short: %d bytes", len(data))
	}

	m := &Message{}
	buf := bytes.NewReader(data)

	m.Type, _ = buf.ReadByte()
	binary.Read(buf, binary.BigEndian, &m.SessionID)
	binary.Read(buf, binary.BigEndian, &m.SeqNum)

	var payloadLen uint32
	binary.Read(buf, binary.BigEndian, &payloadLen)

	if payloadLen > 0 {
		m.Payload = make([]byte, payloadLen)
		buf.Read(m.Payload)
	}

	return m, nil
}

// EncodePayload serializes a struct to bytes
func EncodePayload(v interface{}) ([]byte, error) {
	buf := new(bytes.Buffer)
	enc := gob.NewEncoder(buf)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodePayload deserializes bytes to a struct
func DecodePayload(data []byte, v interface{}) error {
	buf := bytes.NewReader(data)
	dec := gob.NewDecoder(buf)
	return dec.Decode(v)
}

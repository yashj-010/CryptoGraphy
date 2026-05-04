package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"os"
)

func pad(data []byte) []byte {
	p := 16 - (len(data) % 16)
	padding := bytes.Repeat([]byte{byte(p)}, p)
	return append(data, padding...)
}

func main() {
	conn, _ := net.Dial("tcp", "127.0.0.1:65433")
	defer conn.Close()

	// Generate RSA keys
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := &priv.PublicKey

	pubBytes := x509.MarshalPKCS1PublicKey(pub)
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubBytes,
	})

	// Receive server public key
	serverPubPEM := make([]byte, 2048)
	n, _ := conn.Read(serverPubPEM)

	block, _ := pem.Decode(serverPubPEM[:n])
	serverPub, _ := x509.ParsePKCS1PublicKey(block.Bytes)

	fmt.Println("Received server public key")

	// AES key
	aesKey := make([]byte, 16)
	rand.Read(aesKey)

	iv := make([]byte, 16)
	rand.Read(iv)

	encAES, _ := rsa.EncryptOAEP(
		sha256.New(),
		rand.Reader,
		serverPub,
		aesKey,
		nil,
	)

	conn.Write(encAES)
	fmt.Println("AES key sent")

	// File
	filename := "secret.txt"
	os.WriteFile(filename, []byte("Confidential data\n"), 0644)

	data, _ := os.ReadFile(filename)

	blockCipher, _ := aes.NewCipher(aesKey)
	mode := cipher.NewCBCEncrypter(blockCipher, iv)

	padded := pad(data)
	encFile := make([]byte, len(padded))
	mode.CryptBlocks(encFile, padded)

	// HMAC
	hmacKey := make([]byte, 32)
	rand.Read(hmacKey)

	h := hmac.New(sha256.New, hmacKey)
	h.Write(encFile)
	mac := h.Sum(nil)

	// Signature
	hash := sha256.Sum256(encFile)
	signature, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, hash[:], nil)

	// Build metadata
	buf := new(bytes.Buffer)

	binary.Write(buf, binary.BigEndian, uint32(len(filename)))
	buf.Write([]byte(filename))
	binary.Write(buf, binary.BigEndian, uint32(len(encFile)))
	buf.Write(iv)
	buf.Write(mac)
	buf.Write(signature)
	buf.Write(hmacKey)
	buf.Write(pubPEM)

	meta := buf.Bytes()

	binary.Write(conn, binary.BigEndian, uint32(len(meta)))
	conn.Write(meta)

	// Send file
	sent := 0
	for sent < len(encFile) {
		chunk := encFile[sent:]
		n, _ := conn.Write(chunk)
		sent += n
		fmt.Printf("\rProgress: %d/%d", sent, len(encFile))
	}

	fmt.Println("\nFile sent securely!")
}

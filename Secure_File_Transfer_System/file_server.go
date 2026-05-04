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
	"io"
	"net"
	"os"
)

func unpad(data []byte) []byte {
	padLen := int(data[len(data)-1])
	return data[:len(data)-padLen]
}

func main() {
	listener, _ := net.Listen("tcp", "127.0.0.1:65433")
	defer listener.Close()

	fmt.Println("File server listening on 65433...")

	// Generate RSA keys
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := &priv.PublicKey

	pubBytes := x509.MarshalPKCS1PublicKey(pub)
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubBytes,
	})

	conn, _ := listener.Accept()
	defer conn.Close()

	// Send public key
	conn.Write(pubPEM)

	// Receive encrypted AES key
	encAES := make([]byte, 256)
	io.ReadFull(conn, encAES)

	aesKey, _ := rsa.DecryptOAEP(
		sha256.New(),
		rand.Reader,
		priv,
		encAES,
		nil,
	)

	fmt.Println("AES key decrypted")

	// Read metadata size
	sizeBuf := make([]byte, 4)
	conn.Read(sizeBuf)
	metaSize := binary.BigEndian.Uint32(sizeBuf)

	meta := make([]byte, metaSize)
	conn.Read(meta)

	buf := bytes.NewBuffer(meta)

	var filenameLen uint32
	binary.Read(buf, binary.BigEndian, &filenameLen)
	filename := make([]byte, filenameLen)
	buf.Read(filename)

	var fileSize uint32
	binary.Read(buf, binary.BigEndian, &fileSize)

	iv := make([]byte, 16)
	buf.Read(iv)

	hmacVal := make([]byte, 32)
	buf.Read(hmacVal)

	signature := make([]byte, 256)
	buf.Read(signature)

	hmacKey := make([]byte, 32)
	buf.Read(hmacKey)

	pubKeyBytes := make([]byte, buf.Len())
	buf.Read(pubKeyBytes)

	block, _ := pem.Decode(pubKeyBytes)
	clientPub, _ := x509.ParsePKCS1PublicKey(block.Bytes)

	// Receive file
	encFile := make([]byte, fileSize)
	io.ReadFull(conn, encFile)

	fmt.Println("Received file")

	// Verify signature
	hash := sha256.Sum256(encFile)
	err := rsa.VerifyPSS(clientPub, crypto.SHA256, hash[:], signature, nil)
	if err != nil {
		fmt.Println("Signature INVALID")
		return
	}
	fmt.Println("Signature VERIFIED")

	// Verify HMAC
	h := hmac.New(sha256.New, hmacKey)
	h.Write(encFile)
	if !hmac.Equal(h.Sum(nil), hmacVal) {
		fmt.Println("HMAC mismatch")
		return
	}
	fmt.Println("HMAC VERIFIED")

	// Decrypt AES
	blockCipher, _ := aes.NewCipher(aesKey)
	mode := cipher.NewCBCDecrypter(blockCipher, iv)

	decrypted := make([]byte, len(encFile))
	mode.CryptBlocks(decrypted, encFile)

	decrypted = unpad(decrypted)

	outFile := "received_" + string(filename)
	os.WriteFile(outFile, decrypted, 0644)

	fmt.Println("File saved:", outFile)
}
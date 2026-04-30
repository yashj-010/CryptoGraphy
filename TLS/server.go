package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
)

func recvMsg(conn net.Conn) []byte {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	buf := make([]byte, length)
	conn.Read(buf)
	return buf
}

func sendMsg(conn net.Conn, data []byte) {
	length := uint32(len(data))
	binary.Write(conn, binary.BigEndian, length)
	conn.Write(data)
}

func unpad(data []byte) []byte {
	p := int(data[len(data)-1])
	return data[:len(data)-p]
}

func decryptAES(key, iv, ct []byte) []byte {
	block, _ := aes.NewCipher(key)
	mode := cipher.NewCBCDecrypter(block, iv)

	pt := make([]byte, len(ct))
	mode.CryptBlocks(pt, ct)
	return pt
}

func main() {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := &priv.PublicKey

	listener, _ := net.Listen("tcp", "127.0.0.1:65434")
	defer listener.Close()

	fmt.Println("[Server] Listening...")

	conn, _ := listener.Accept()
	defer conn.Close()

	// ---- CLIENT HELLO ----
	var ch map[string]interface{}
	json.Unmarshal(recvMsg(conn), &ch)

	fmt.Println("[Server] CLIENT_HELLO:", ch["algorithms"])

	// ---- SERVER HELLO ----
	pubBytes, _ := x509.MarshalPKIXPublicKey(pub)
	pubPem := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})

	resp, _ := json.Marshal(map[string]interface{}{
		"type":              "SERVER_HELLO",
		"server_public_key": string(pubPem),
	})
	sendMsg(conn, resp)

	// ---- KEY EXCHANGE ----
	var ke map[string]string
	json.Unmarshal(recvMsg(conn), &ke)

	encSession, _ := base64.StdEncoding.DecodeString(ke["encrypted_session_key"])
	hmacKey, _ := base64.StdEncoding.DecodeString(ke["hmac_key"])

	block, _ := pem.Decode([]byte(ke["client_pub"]))
	pubKey, _ := x509.ParsePKIXPublicKey(block.Bytes)
	clientPub := pubKey.(*rsa.PublicKey)

	sessionKey, _ := rsa.DecryptOAEP(
		sha256.New(), rand.Reader, priv, encSession, nil,
	)

	fmt.Println("[Server] Session established")

	// ---- MESSAGES ----
	seqExpected := 0

	for {
		var pkt map[string]string
		json.Unmarshal(recvMsg(conn), &pkt)

		if pkt["type"] != "SECURE_MESSAGE" {
			break
		}

		seq := int(pkt["seq"][0]) // simple parse

		if seq != seqExpected {
			fmt.Println("[Server] Replay detected")
			break
		}
		seqExpected++

		iv, _ := base64.StdEncoding.DecodeString(pkt["iv"])
		ct, _ := base64.StdEncoding.DecodeString(pkt["ciphertext"])
		mac, _ := base64.StdEncoding.DecodeString(pkt["hmac"])
		sig, _ := base64.StdEncoding.DecodeString(pkt["signature"])

		// Verify signature
		hash := sha256.Sum256(ct)
		if rsa.VerifyPSS(clientPub, crypto.SHA256, hash[:], sig, nil) != nil {
			fmt.Println("[Server] Signature failed")
			break
		}

		// Verify HMAC
		h := hmac.New(sha256.New, hmacKey)
		h.Write(ct)
		expected := h.Sum(nil)

		if !hmac.Equal(mac, expected) {
			fmt.Println("[Server] HMAC failed")
			break
		}

		msg := string(unpad(decryptAES(sessionKey, iv, ct)))
		fmt.Println("[Server] Received:", msg)
	}

	fmt.Println("[Server] Done")
}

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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
)

func sendMsg(conn net.Conn, data []byte) {
	length := uint32(len(data))
	binary.Write(conn, binary.BigEndian, length)
	conn.Write(data)
}

func recvMsg(conn net.Conn) []byte {
	var length uint32
	binary.Read(conn, binary.BigEndian, &length)
	buf := make([]byte, length)
	conn.Read(buf)
	return buf
}

func pad(data []byte) []byte {
	p := 16 - len(data)%16
	return append(data, bytes.Repeat([]byte{byte(p)}, p)...)
}

func encryptAES(key, iv, pt []byte) []byte {
	block, _ := aes.NewCipher(key)
	mode := cipher.NewCBCEncrypter(block, iv)

	ct := make([]byte, len(pt))
	mode.CryptBlocks(ct, pt)
	return ct
}

func main() {
	conn, _ := net.Dial("tcp", "127.0.0.1:65434")
	defer conn.Close()

	fmt.Println("[Client] Connected")

	priv, _ := rsa.GenerateKey(rand.Reader, 2048)

	pubBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPem := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})

	// HELLO
	ch, _ := json.Marshal(map[string]interface{}{
		"type": "CLIENT_HELLO",
	})
	sendMsg(conn, ch)

	// SERVER HELLO
	var sh map[string]string
	json.Unmarshal(recvMsg(conn), &sh)

	block, _ := pem.Decode([]byte(sh["server_public_key"]))
	pubKey, _ := x509.ParsePKIXPublicKey(block.Bytes)
	serverPub := pubKey.(*rsa.PublicKey)

	// KEY EXCHANGE
	sessionKey := make([]byte, 32)
	hmacKey := make([]byte, 32)
	rand.Read(sessionKey)
	rand.Read(hmacKey)

	enc, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, serverPub, sessionKey, nil)

	ke, _ := json.Marshal(map[string]string{
		"type":                  "KEY_EXCHANGE",
		"encrypted_session_key": base64.StdEncoding.EncodeToString(enc),
		"hmac_key":              base64.StdEncoding.EncodeToString(hmacKey),
		"client_pub":            string(pubPem),
	})
	sendMsg(conn, ke)

	// MESSAGES
	msgs := []string{"Hello", "Secure world", "Bye"}

	for i, m := range msgs {
		iv := make([]byte, 16)
		rand.Read(iv)

		ct := encryptAES(sessionKey, iv, pad([]byte(m)))

		h := hmac.New(sha256.New, hmacKey)
		h.Write(ct)
		mac := h.Sum(nil)

		hash := sha256.Sum256(ct)
		sig, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, hash[:], nil)

		packet, _ := json.Marshal(map[string]string{
			"type":       "SECURE_MESSAGE",
			"seq":        string(rune(i)),
			"iv":         base64.StdEncoding.EncodeToString(iv),
			"ciphertext": base64.StdEncoding.EncodeToString(ct),
			"hmac":       base64.StdEncoding.EncodeToString(mac),
			"signature":  base64.StdEncoding.EncodeToString(sig),
		})

		sendMsg(conn, packet)
		fmt.Println("[Client] Sent:", m)
	}
}
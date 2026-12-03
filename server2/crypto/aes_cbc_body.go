package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
)

// AES-256 ключ (32 байта). Один и тот же на сервере и агенте.
var bodyKey = []byte{
	0x4a, 0x7b, 0x2c, 0x9d, 0x1e, 0x5f, 0x8a, 0x3b,
	0x7c, 0x2d, 0x9e, 0x4f, 0x6a, 0x1b, 0x8c, 0x3d,
	0x5e, 0x2f, 0x7a, 0x1c, 0x9b, 0x4d, 0x6e, 0x2a,
	0x8f, 0x1d, 0x7c, 0x3e, 0x5a, 0x2b, 0x9d, 0x4f,
}

func pkcs7Pad2(data []byte) []byte {
	pad := aes.BlockSize - (len(data) % aes.BlockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		return nil, fmt.Errorf("invalid padding")
	}
	for i := 0; i < pad; i++ {
		if data[len(data)-1-i] != byte(pad) {
			return nil, fmt.Errorf("invalid padding byte at %d: got 0x%02x, want 0x%02x",
				i, data[len(data)-1-i], pad)
		}
	}
	return data[:len(data)-pad], nil
}

// EncryptBody: AES-256-CBC + PKCS7 → base64(IV || ciphertext)
func EncryptBody(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(bodyKey)
	if err != nil {
		return "", err
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	padded := pkcs7Pad2(plaintext)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	result := append(iv, ciphertext...)
	return base64.StdEncoding.EncodeToString(result), nil
}

// DecryptBody: base64(IV || ciphertext) → AES-256-CBC decrypt → unpad
func DecryptBody(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if len(raw) < aes.BlockSize {
		return nil, fmt.Errorf("data too short")
	}

	iv := raw[:aes.BlockSize]
	ciphertext := raw[aes.BlockSize:]

	block, err := aes.NewCipher(bodyKey)
	if err != nil {
		return nil, err
	}

	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext not aligned")
	}

	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

	headLen := len(plaintext)
	if headLen > 16 {
		headLen = 16
	}
	log.Printf("[CRYPTO] DecryptBody: raw_len=%d iv=%x ct_len=%d pt_first16=%x",
		len(raw), iv, len(ciphertext), plaintext[:headLen])

	return pkcs7Unpad(plaintext)
}

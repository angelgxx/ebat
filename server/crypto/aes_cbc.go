package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
)

type EncryptedFile struct {
	Key  string
	IV   string
	Blob string
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padText...)
}

func EncryptFileAES_CBC(filePath string, keySize int) (EncryptedFile, error) {
	if keySize != 16 && keySize != 24 && keySize != 32 {
		return EncryptedFile{}, fmt.Errorf("invalid AES key size: %d (use 16, 24, or 32)", keySize)
	}

	plaintext, err := os.ReadFile(filePath)
	if err != nil {
		return EncryptedFile{}, fmt.Errorf("read file: %w", err)
	}
	if len(plaintext) == 0 {
		return EncryptedFile{}, fmt.Errorf("file is empty: %s", filePath)
	}

	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return EncryptedFile{}, fmt.Errorf("generate key: %w", err)
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return EncryptedFile{}, fmt.Errorf("generate iv: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return EncryptedFile{}, fmt.Errorf("create cipher: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	return EncryptedFile{
		Key:  base64.StdEncoding.EncodeToString(key),
		IV:   base64.StdEncoding.EncodeToString(iv),
		Blob: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

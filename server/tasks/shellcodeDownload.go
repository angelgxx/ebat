package tasks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"server/crypto"
)

const shellcodeDir = "shellcode"

func QueueShellcodeFile(agentID, fileName string, keySize int) error {
	if fileName == "" || fileName == "." || fileName == ".." {
		return fmt.Errorf("invalid file name")
	}
	if strings.ContainsAny(fileName, `/\`) || filepath.Base(fileName) != fileName {
		return fmt.Errorf("file name must not contain path separators")
	}

	fullPath := filepath.Join(shellcodeDir, fileName)

	info, err := os.Stat(fullPath)
	if err != nil {
		return fmt.Errorf("stat file %s: %w", fullPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", fullPath)
	}

	enc, err := crypto.EncryptFileAES_CBC(fullPath, keySize)
	if err != nil {
		return fmt.Errorf("encrypt shellcode file: %w", err)
	}

	task := map[string]any{
		"shellcode": map[string]any{
			"blob": enc.Blob,
			"key":  enc.Key,
			"iv":   enc.IV,
		},
	}

	if err := TaskAdd(agentID, task); err != nil {
		return err
	}

	return nil
}

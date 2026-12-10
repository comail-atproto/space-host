package authvault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

func (s *Store) writeLocked(state diskState) error {
	plaintext, err := json.Marshal(state)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, magic)
	data := make([]byte, 0, len(magic)+len(nonce)+len(ciphertext))
	data = append(data, magic...)
	data = append(data, nonce...)
	data = append(data, ciphertext...)
	if len(data) > maxVaultBytes {
		return errors.New("authvault: encrypted vault exceeds safety bound")
	}
	parent := filepath.Dir(s.vaultPath)
	tmp, err := os.CreateTemp(parent, ".oauth-vault-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.vaultPath); err != nil {
		return err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Store) read(ctx context.Context, use func(diskState) error) error {
	return s.readItems(ctx, nil, use)
}

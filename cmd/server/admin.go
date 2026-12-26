package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The persisted admin credential is separate from the config served by the panel.
// Never reuse the inference key on missing/empty credentials or on an I/O failure.
func loadAdminKey(path, inferenceKey string) (string, error) {
	key, supplied := os.LookupEnv("WB2A_ADMIN_KEY")
	if !supplied {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return "", err
			}
			var entropy [32]byte
			if _, err = rand.Read(entropy[:]); err != nil {
				return "", err
			}
			key = base64.RawURLEncoding.EncodeToString(entropy[:])
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return "", err
			}
			_, err = io.WriteString(f, key+"\n")
			if err == nil {
				err = f.Sync()
			}
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return "", err
			}
		} else {
			if err != nil {
				return "", err
			}
			if !info.Mode().IsRegular() || info.Size() > 4096 || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
				return "", fmt.Errorf("invalid panel admin key file or permissions: %s (expected a private file, mode 0600)", path)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			key = string(raw)
		}
	}
	key = strings.TrimSpace(key)
	if len(key) < 24 || len(key) > 4096 || strings.IndexFunc(key, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", errors.New("invalid admin key: use 24 to 4096 printable ASCII characters without spaces")
	}
	if key == strings.TrimSpace(inferenceKey) {
		return "", errors.New("admin and inference keys must be different")
	}
	return key, nil
}

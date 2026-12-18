package crypto

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNoEncrypt(t *testing.T) {
	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	destPath := filepath.Join(tempDir, "out.zip")
	payload := []byte("PK\x03\x04fake-zip-contents")

	if err := os.WriteFile(sourcePath, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	var encrypter Encrypter = NoEncrypt{}
	if extension := encrypter.Extension(); extension != "" {
		t.Fatalf("Extension() = %q, want empty string", extension)
	}

	if err := encrypter.Encrypt(context.Background(), sourcePath, destPath); err != nil {
		t.Fatalf("Encrypt() error: %v", err)
	}

	actual, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatalf("destination contents = %q, want %q", actual, payload)
	}

	info, err := os.Stat(destPath)
	if err != nil {
		t.Fatalf("stat destination: %v", err)
	}
	if permissions := info.Mode().Perm(); permissions != 0o600 {
		t.Fatalf("destination mode = %o, want 0600", permissions)
	}
}

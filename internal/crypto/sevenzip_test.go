package crypto

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNewSevenZipValidation(t *testing.T) {
	if _, err := NewSevenZip(""); !errors.Is(err, ErrSevenZipPasswordEmpty) {
		t.Fatalf("NewSevenZip(\"\") error = %v, want %v", err, ErrSevenZipPasswordEmpty)
	}
	if _, err := NewSevenZip("bad\npassword"); !errors.Is(err, ErrSevenZipPasswordNewline) {
		t.Fatalf("NewSevenZip(newline) error = %v, want %v", err, ErrSevenZipPasswordNewline)
	}
	if _, err := NewSevenZip("bad\rpassword"); !errors.Is(err, ErrSevenZipPasswordNewline) {
		t.Fatalf("NewSevenZip(CR) error = %v, want %v", err, ErrSevenZipPasswordNewline)
	}

	encrypter, err := NewSevenZip("valid-password")
	if err != nil {
		t.Fatalf("NewSevenZip() error: %v", err)
	}
	if extension := encrypter.Extension(); extension != ".7z" {
		t.Fatalf("Extension() = %q, want %q", extension, ".7z")
	}
	if encrypter.BinaryPath != "7z" {
		t.Fatalf("BinaryPath = %q, want %q", encrypter.BinaryPath, "7z")
	}
}

func TestSevenZipEncryptRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("7z binary not installed")
	}

	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	destPath := filepath.Join(tempDir, "out.zip.7z")
	extractDir := filepath.Join(tempDir, "extracted")
	payload := []byte("PK\x03\x04sensitive-vault-contents-123456")
	password := " s3cr3t-$!-password "

	if err := os.WriteFile(sourcePath, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	// Pre-create an empty destination file to match exporter.go's temp file flow.
	if err := os.WriteFile(destPath, nil, 0o600); err != nil {
		t.Fatalf("pre-create destination: %v", err)
	}

	encrypter, err := NewSevenZip(password)
	if err != nil {
		t.Fatalf("NewSevenZip() error: %v", err)
	}
	if err := encrypter.Encrypt(context.Background(), sourcePath, destPath); err != nil {
		t.Fatalf("Encrypt() error: %v", err)
	}

	info, err := os.Stat(destPath)
	if err != nil {
		t.Fatalf("stat destination: %v", err)
	}
	if permissions := info.Mode().Perm(); permissions != 0o600 {
		t.Fatalf("destination mode = %o, want 0600", permissions)
	}

	// Verify both payload and filename are hidden by header encryption (-mhe=on).
	rawArchive, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	if bytes.Contains(rawArchive, []byte("sensitive-vault-contents")) {
		t.Fatal("encrypted archive contains plaintext payload")
	}
	if bytes.Contains(rawArchive, []byte("export.zip")) {
		t.Fatal("encrypted archive contains plaintext filename")
	}

	// Wrong password must fail to open the archive.
	wrongCmd := exec.Command("7z", "t", "-pwrong-password", "--", destPath)
	if err := wrongCmd.Run(); err == nil {
		t.Fatal("expected 7z test with wrong password to fail")
	}

	// Correct password must extract the exact original zip file.
	extractCmd := exec.Command("7z", "x", "-p"+password, "-y", "-o"+extractDir, "--", destPath)
	if output, err := extractCmd.CombinedOutput(); err != nil {
		t.Fatalf("7z extract failed: %v\n%s", err, output)
	}
	extracted, err := os.ReadFile(filepath.Join(extractDir, "export.zip"))
	if err != nil {
		t.Fatalf("read extracted file: %v", err)
	}
	if !bytes.Equal(extracted, payload) {
		t.Fatalf("extracted contents = %q, want %q", extracted, payload)
	}
}

func TestSevenZipEncryptCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	encrypter, err := NewSevenZip("secret")
	if err != nil {
		t.Fatalf("NewSevenZip() error: %v", err)
	}

	tempDir := t.TempDir()
	err = encrypter.Encrypt(ctx, filepath.Join(tempDir, "in.zip"), filepath.Join(tempDir, "out.zip.7z"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Encrypt() error = %v, want context.Canceled", err)
	}
}

func TestSevenZipEncryptMissingBinary(t *testing.T) {
	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	if err := os.WriteFile(sourcePath, []byte("data"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	encrypter := SevenZip{
		BinaryPath: filepath.Join(tempDir, "does-not-exist-7z"),
		Password:   "secret",
	}
	if err := encrypter.Encrypt(context.Background(), sourcePath, filepath.Join(tempDir, "out.zip.7z")); err == nil {
		t.Fatal("expected error for missing 7z binary")
	}
}

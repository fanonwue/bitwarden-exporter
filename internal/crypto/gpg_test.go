package crypto

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNewGPGValidation(t *testing.T) {
	if _, err := NewGPG("", ""); !errors.Is(err, ErrGPGPasswordEmpty) {
		t.Fatalf("error = %v, want ErrGPGPasswordEmpty", err)
	}
	if _, err := NewGPG("", "bad\npassword"); !errors.Is(err, ErrGPGPasswordNewline) {
		t.Fatalf("error = %v, want ErrGPGPasswordNewline", err)
	}
	if _, err := NewGPG("", "bad\rpassword"); !errors.Is(err, ErrGPGPasswordNewline) {
		t.Fatalf("error = %v, want ErrGPGPasswordNewline", err)
	}

	sym, err := NewGPG("", "valid-password")
	if err != nil {
		t.Fatalf("NewGPG symmetric error: %v", err)
	}
	if sym.Extension() != ".gpg" {
		t.Fatalf("Extension() = %q, want %q", sym.Extension(), ".gpg")
	}
	if sym.BinaryPath != "gpg" || sym.PublicKey != "" || sym.Password != "valid-password" {
		t.Fatalf("unexpected symmetric GPG struct: %+v", sym)
	}

	asym, err := NewGPG("fake-public-key", "ignored-password")
	if err != nil {
		t.Fatalf("NewGPG asymmetric error: %v", err)
	}
	if asym.PublicKey != "fake-public-key" || asym.Password != "" {
		t.Fatalf("unexpected asymmetric GPG struct: %+v", asym)
	}
}

func TestParsePrimaryFingerprints(t *testing.T) {
	listing := strings.Join([]string{
		"tru::1:1797639298:0:3:1:5",
		"pub:-:255:22:FB6438CE4900E5D4:1797639298:::-:::scESC:::::ed25519:::0:",
		"fpr:::::::::D6FDA8730D44FAF19CC606DEFB6438CE4900E5D4:",
		"sub:-:255:18:4CF7073E1BCF555F:1797639298::::::e:::::cv25519::",
		"fpr:::::::::213BB716FC69A3AE2A6486034CF7073E1BCF555F:",
		"pub:-:255:22:AAAAAAAAAAAAAAAA:1797639298:::-:::scESC:::::ed25519:::0:",
		"fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:",
	}, "\n")

	got := parsePrimaryFingerprints([]byte(listing))
	want := []string{
		"D6FDA8730D44FAF19CC606DEFB6438CE4900E5D4",
		"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("fingerprints = %v, want %v", got, want)
	}
}

func generateTestGPGKeyPair(t *testing.T) (gnupgHome string, armoredPub []byte, binaryPub []byte) {
	t.Helper()
	var err error
	gnupgHome, err = os.MkdirTemp("", "gpgtest-*")
	if err != nil {
		t.Fatalf("create temp GNUPGHOME: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", gnupgHome, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(gnupgHome)
	})

	batch := `%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Test Backup
Name-Email: backup@example.com
Expire-Date: 0
%commit
`
	genCmd := exec.Command("gpg", "--homedir", gnupgHome, "--batch", "--no-tty", "--gen-key")
	genCmd.Stdin = strings.NewReader(batch)
	if out, err := genCmd.CombinedOutput(); err != nil {
		t.Fatalf("gpg --gen-key failed: %v\n%s", err, out)
	}

	armoredPub, err = exec.Command("gpg", "--homedir", gnupgHome, "--batch", "--armor", "--export", "backup@example.com").Output()
	if err != nil {
		t.Fatalf("gpg --armor --export failed: %v", err)
	}
	binaryPub, err = exec.Command("gpg", "--homedir", gnupgHome, "--batch", "--export", "backup@example.com").Output()
	if err != nil {
		t.Fatalf("gpg --export failed: %v", err)
	}
	return gnupgHome, armoredPub, binaryPub
}

func TestGPGEncryptAsymmetricRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg binary not installed")
	}

	gnupgHome, armoredPub, binaryPub := generateTestGPGKeyPair(t)
	payload := []byte("PK\x03\x04sensitive-vault-asymmetric-payload")

	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{name: "armored public key", key: armoredPub},
		{name: "binary public key", key: binaryPub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			sourcePath := filepath.Join(tempDir, "export.zip")
			destPath := filepath.Join(tempDir, "out.zip.gpg")

			if err := os.WriteFile(sourcePath, payload, 0o600); err != nil {
				t.Fatalf("write source: %v", err)
			}
			// Pre-create empty destination to match exporter.go temp file behavior.
			if err := os.WriteFile(destPath, nil, 0o600); err != nil {
				t.Fatalf("pre-create destination: %v", err)
			}

			encrypter, err := NewGPG(string(tc.key), "")
			if err != nil {
				t.Fatalf("NewGPG() error: %v", err)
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

			raw, err := os.ReadFile(destPath)
			if err != nil {
				t.Fatalf("read destination: %v", err)
			}
			if bytes.Contains(raw, []byte("sensitive-vault-asymmetric-payload")) {
				t.Fatal("encrypted output contains plaintext payload")
			}

			decryptCmd := exec.Command("gpg", "--homedir", gnupgHome, "--batch", "--no-tty", "--decrypt", "--", destPath)
			var stdout, stderr bytes.Buffer
			decryptCmd.Stdout = &stdout
			decryptCmd.Stderr = &stderr
			if err := decryptCmd.Run(); err != nil {
				t.Fatalf("gpg --decrypt failed: %v\n%s", err, stderr.String())
			}
			if !bytes.Equal(stdout.Bytes(), payload) {
				t.Fatalf("decrypted payload = %q, want %q", stdout.Bytes(), payload)
			}
		})
	}
}

func TestGPGEncryptSymmetricRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg binary not installed")
	}

	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	destPath := filepath.Join(tempDir, "out.zip.gpg")
	payload := []byte("PK\x03\x04sensitive-vault-symmetric-payload")
	password := " s3cr3t-$!-password "

	if err := os.WriteFile(sourcePath, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	if err := os.WriteFile(destPath, nil, 0o600); err != nil {
		t.Fatalf("pre-create destination: %v", err)
	}

	encrypter, err := NewGPG("", password)
	if err != nil {
		t.Fatalf("NewGPG() error: %v", err)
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

	raw, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if bytes.Contains(raw, []byte("sensitive-vault-symmetric-payload")) {
		t.Fatal("encrypted output contains plaintext payload")
	}

	decHome, err := os.MkdirTemp("", "gpgdec-*")
	if err != nil {
		t.Fatalf("create decrypt GNUPGHOME: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", decHome, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(decHome)
	})

	wrongCmd := exec.Command("gpg", "--homedir", decHome, "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--decrypt", "--", destPath)
	wrongCmd.Stdin = strings.NewReader("wrong-password\n")
	if err := wrongCmd.Run(); err == nil {
		t.Fatal("expected decrypt with wrong password to fail")
	}

	decryptCmd := exec.Command("gpg", "--homedir", decHome, "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--decrypt", "--", destPath)
	decryptCmd.Stdin = strings.NewReader(password + "\n")
	var stdout, stderr bytes.Buffer
	decryptCmd.Stdout = &stdout
	decryptCmd.Stderr = &stderr
	if err := decryptCmd.Run(); err != nil {
		t.Fatalf("gpg symmetric --decrypt failed: %v\n%s", err, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), payload) {
		t.Fatalf("decrypted payload = %q, want %q", stdout.Bytes(), payload)
	}
}

func TestGPGEncryptInvalidPublicKey(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg binary not installed")
	}

	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	if err := os.WriteFile(sourcePath, []byte("data"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	encrypter, err := NewGPG("not-a-valid-gpg-key", "")
	if err != nil {
		t.Fatalf("NewGPG() error: %v", err)
	}
	if err := encrypter.Encrypt(context.Background(), sourcePath, filepath.Join(tempDir, "out.zip.gpg")); err == nil {
		t.Fatal("expected error for invalid public key")
	}
}

func TestGPGEncryptCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	encrypter, err := NewGPG("", "secret")
	if err != nil {
		t.Fatalf("NewGPG() error: %v", err)
	}

	tempDir := t.TempDir()
	err = encrypter.Encrypt(ctx, filepath.Join(tempDir, "in.zip"), filepath.Join(tempDir, "out.zip.gpg"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Encrypt() error = %v, want context.Canceled", err)
	}
}

func TestGPGEncryptMissingBinary(t *testing.T) {
	tempDir := t.TempDir()
	sourcePath := filepath.Join(tempDir, "export.zip")
	if err := os.WriteFile(sourcePath, []byte("data"), 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	encrypter := GPG{
		BinaryPath: filepath.Join(tempDir, "does-not-exist-gpg"),
		Password:   "secret",
	}
	if err := encrypter.Encrypt(context.Background(), sourcePath, filepath.Join(tempDir, "out.zip.gpg")); err == nil {
		t.Fatal("expected error for missing gpg binary")
	}
}

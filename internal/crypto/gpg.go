package crypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Sentinel errors returned for invalid GPG configuration or keys.
var (
	ErrGPGPasswordEmpty   = errors.New("gpg backup password must not be empty")
	ErrGPGPasswordNewline = errors.New("gpg backup password must not contain newline characters")
	ErrGPGNoPublicKey     = errors.New("gpg public key did not contain any importable keys")
)

// GPG encrypts a plaintext export archive into a `.gpg` file by invoking the
// external `gpg` CLI inside an isolated temporary GNUPGHOME.
//
// When PublicKey is non-empty, encryption is asymmetric (OpenPGP public-key
// encryption to the imported key(s)). Otherwise, encryption falls back to
// symmetric AES-256 encryption using Password.
type GPG struct {
	// BinaryPath is the name or path of the gpg executable. Defaults to "gpg".
	BinaryPath string

	// PublicKey is an ASCII-armored or binary OpenPGP public key.
	// When set, asymmetric encryption is used and Password is ignored.
	PublicKey string

	// Password is the passphrase used for symmetric encryption when PublicKey
	// is empty.
	Password string
}

// NewGPG creates a GPG encrypter backed by the default `gpg` binary.
// If publicKey is non-empty, asymmetric mode is selected and password is
// ignored; otherwise symmetric mode is selected and password is validated.
func NewGPG(publicKey, password string) (GPG, error) {
	if strings.TrimSpace(publicKey) != "" {
		return GPG{
			BinaryPath: "gpg",
			PublicKey:  publicKey,
		}, nil
	}
	if err := validateGPGPassword(password); err != nil {
		return GPG{}, err
	}
	return GPG{
		BinaryPath: "gpg",
		Password:   password,
	}, nil
}

// Extension returns ".gpg" so the output file ends in ".zip.gpg".
func (GPG) Extension() string {
	return ".gpg"
}

// Encrypt writes a GPG-encrypted copy of sourcePath and atomically places it at
// destPath with mode 0600.
//
// All gpg invocations run with an isolated temporary GNUPGHOME so the host
// keyring is never touched. In symmetric mode, the passphrase is supplied via
// `--passphrase-fd 0` so it never appears in the gpg subprocess command line.
func (g GPG) Encrypt(ctx context.Context, sourcePath, destPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	isAsymmetric := strings.TrimSpace(g.PublicKey) != ""
	if !isAsymmetric {
		if err := validateGPGPassword(g.Password); err != nil {
			return err
		}
	}

	binaryPath := g.BinaryPath
	if binaryPath == "" {
		binaryPath = "gpg"
	}

	// Use the default temp directory (typically /tmp) so gpg-agent Unix socket
	// paths stay well under the sun_path length limit.
	gnupgHome, err := os.MkdirTemp("", "gpg-*")
	if err != nil {
		return fmt.Errorf("create temporary GNUPGHOME: %w", err)
	}
	defer func() {
		// Best-effort shutdown so symmetric runs do not leave gpg-agent behind.
		_ = exec.Command("gpgconf", "--homedir", gnupgHome, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(gnupgHome)
	}()

	// Stage the encrypted output inside a private (0700) sibling directory so
	// it is never world-readable before chmod 0600 and renames atomically.
	tempDir, err := os.MkdirTemp(filepath.Dir(destPath), ".gpg-*")
	if err != nil {
		return fmt.Errorf("create gpg staging directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	tempArchive := filepath.Join(tempDir, "archive.gpg")

	if isAsymmetric {
		if err := g.encryptAsymmetric(ctx, binaryPath, gnupgHome, sourcePath, tempArchive); err != nil {
			return err
		}
	} else {
		if err := g.encryptSymmetric(ctx, binaryPath, gnupgHome, sourcePath, tempArchive); err != nil {
			return err
		}
	}

	if err := os.Chmod(tempArchive, 0o600); err != nil {
		return fmt.Errorf("set gpg archive permissions: %w", err)
	}
	if err := syncFile(tempArchive); err != nil {
		return fmt.Errorf("sync gpg archive: %w", err)
	}
	if err := os.Rename(tempArchive, destPath); err != nil {
		return fmt.Errorf("move gpg archive into place: %w", err)
	}
	return nil
}

func (g GPG) encryptAsymmetric(ctx context.Context, binaryPath, gnupgHome, sourcePath, destPath string) error {
	if _, err := runGPG(
		ctx,
		binaryPath,
		strings.NewReader(g.PublicKey),
		"--homedir", gnupgHome,
		"--batch",
		"--no-tty",
		"--import",
	); err != nil {
		return fmt.Errorf("gpg import public key failed: %w", err)
	}

	listing, err := runGPG(
		ctx,
		binaryPath,
		nil,
		"--homedir", gnupgHome,
		"--batch",
		"--no-tty",
		"--with-colons",
		"--list-keys",
	)
	if err != nil {
		return fmt.Errorf("gpg list imported keys failed: %w", err)
	}

	recipients := parsePrimaryFingerprints(listing)
	if len(recipients) == 0 {
		return ErrGPGNoPublicKey
	}

	args := []string{
		"--homedir", gnupgHome,
		"--batch",
		"--no-tty",
		"--yes",
		"--trust-model", "always",
		"-z", "0",
		"--output", destPath,
	}
	for _, recipient := range recipients {
		args = append(args, "--recipient", recipient)
	}
	args = append(args, "--encrypt", "--", sourcePath)

	if _, err := runGPG(ctx, binaryPath, nil, args...); err != nil {
		return fmt.Errorf("gpg asymmetric encrypt failed: %w", err)
	}
	return nil
}

func (g GPG) encryptSymmetric(ctx context.Context, binaryPath, gnupgHome, sourcePath, destPath string) error {
	_, err := runGPG(
		ctx,
		binaryPath,
		strings.NewReader(g.Password+"\n"),
		"--homedir", gnupgHome,
		"--batch",
		"--no-tty",
		"--yes",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
		"--cipher-algo", "AES256",
		"-z", "0",
		"--output", destPath,
		"--symmetric",
		"--",
		sourcePath,
	)
	if err != nil {
		return fmt.Errorf("gpg symmetric encrypt failed: %w", err)
	}
	return nil
}

func runGPG(ctx context.Context, binaryPath string, stdin io.Reader, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, binaryPath, args...)
	command.Stdin = stdin

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr

	if err := command.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		errorMessage := strings.TrimSpace(stderr.String())
		if errorMessage == "" {
			errorMessage = strings.TrimSpace(stdout.String())
		}
		if errorMessage != "" {
			return nil, fmt.Errorf("%w: %s", err, errorMessage)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

// parsePrimaryFingerprints extracts primary key fingerprints (fpr records
// directly following pub records) from `gpg --with-colons --list-keys` output.
func parsePrimaryFingerprints(output []byte) []string {
	var fingerprints []string
	inPrimaryKey := false
	for line := range strings.SplitSeq(string(output), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "pub":
			inPrimaryKey = true
		case "sub":
			inPrimaryKey = false
		case "fpr":
			if inPrimaryKey && len(fields) > 9 && fields[9] != "" {
				fingerprints = append(fingerprints, fields[9])
				inPrimaryKey = false
			}
		}
	}
	return fingerprints
}

func validateGPGPassword(password string) error {
	if password == "" {
		return ErrGPGPasswordEmpty
	}
	if strings.ContainsAny(password, "\r\n") {
		return ErrGPGPasswordNewline
	}
	return nil
}

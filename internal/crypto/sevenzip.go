package crypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Sentinel errors returned for invalid 7z backup passwords.
var (
	ErrSevenZipPasswordEmpty   = errors.New("7z backup password must not be empty")
	ErrSevenZipPasswordNewline = errors.New("7z backup password must not contain newline characters")
)

// SevenZip encrypts a plaintext export archive into a password-protected,
// header-encrypted 7z archive by invoking the external `7z` CLI.
type SevenZip struct {
	// BinaryPath is the name or path of the 7z executable. Defaults to "7z".
	BinaryPath string

	// Password is the passphrase used to encrypt the archive.
	Password string
}

// NewSevenZip creates a SevenZip encrypter backed by the default `7z` binary.
func NewSevenZip(password string) (SevenZip, error) {
	if err := validateSevenZipPassword(password); err != nil {
		return SevenZip{}, err
	}
	return SevenZip{
		BinaryPath: "7z",
		Password:   password,
	}, nil
}

// Extension returns ".7z" so the output file ends in ".zip.7z".
func (SevenZip) Extension() string {
	return ".7z"
}

// Encrypt creates an AES-256, header-encrypted 7z archive containing
// sourcePath and atomically places it at destPath with mode 0600.
//
// The password is supplied over stdin via `-p` so it never appears in the `7z`
// subprocess command line.
func (s SevenZip) Encrypt(ctx context.Context, sourcePath, destPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateSevenZipPassword(s.Password); err != nil {
		return err
	}

	binaryPath := s.BinaryPath
	if binaryPath == "" {
		binaryPath = "7z"
	}

	// Stage the archive inside a private (0700) sibling directory with a `.7z`
	// suffix so that:
	//   - `7z` never tries to open an existing empty destPath as an archive,
	//   - the archive is never world-readable even before chmod 0600, and
	//   - renaming into destPath is atomic on the same filesystem.
	tempDir, err := os.MkdirTemp(filepath.Dir(destPath), ".7z-*")
	if err != nil {
		return fmt.Errorf("create 7z staging directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	tempArchive := filepath.Join(tempDir, "archive.7z")

	// -t7z: explicit 7z format regardless of rename target
	// -mhe=on: encrypt archive headers (filenames and metadata)
	// -mx=0: store without re-compressing the already-zipped export
	// -p: prompt for password on stdin so it never enters argv
	// -y: answer yes to any confirmation prompts
	command := exec.CommandContext(
		ctx,
		binaryPath,
		"a",
		"-t7z",
		"-mhe=on",
		"-mx=0",
		"-p",
		"-y",
		"--",
		tempArchive,
		sourcePath,
	)
	// Send the password twice so both single-prompt and verify-prompt 7z
	// versions accept it without blocking.
	command.Stdin = strings.NewReader(s.Password + "\n" + s.Password + "\n")

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr

	if err := command.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		errorMessage := strings.TrimSpace(stderr.String())
		if errorMessage == "" {
			errorMessage = strings.TrimSpace(stdout.String())
		}
		if errorMessage != "" {
			return fmt.Errorf("7z encrypt failed: %w: %s", err, errorMessage)
		}
		return fmt.Errorf("7z encrypt failed: %w", err)
	}

	if err := os.Chmod(tempArchive, 0o600); err != nil {
		return fmt.Errorf("set 7z archive permissions: %w", err)
	}
	if err := syncFile(tempArchive); err != nil {
		return fmt.Errorf("sync 7z archive: %w", err)
	}
	if err := os.Rename(tempArchive, destPath); err != nil {
		return fmt.Errorf("move 7z archive into place: %w", err)
	}
	return nil
}

func validateSevenZipPassword(password string) error {
	if password == "" {
		return ErrSevenZipPasswordEmpty
	}
	if strings.ContainsAny(password, "\r\n") {
		return ErrSevenZipPasswordNewline
	}
	return nil
}

func syncFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

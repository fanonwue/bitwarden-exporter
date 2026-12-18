package crypto

import (
	"context"
	"fmt"
	"io"
	"os"
)

// NoEncrypt is a pass-through Encrypter that copies the plaintext export
// without encrypting it. Useful for local testing or when encryption is
// handled externally (e.g. by an encrypted storage volume).
type NoEncrypt struct{}

// Extension returns "" so the output keeps its ".zip" extension.
func (NoEncrypt) Extension() string {
	return ""
}

// Encrypt copies sourcePath to destPath with restrictive permissions (0600)
// and flushes it to disk before returning.
func (NoEncrypt) Encrypt(ctx context.Context, sourcePath, destPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	sourceFile, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("open source export: %w", err)
	}
	defer sourceFile.Close()

	destFile, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create destination file: %w", err)
	}

	if err := copyWithContext(ctx, destFile, sourceFile); err != nil {
		_ = destFile.Close()
		return fmt.Errorf("copy export file: %w", err)
	}

	if err := destFile.Sync(); err != nil {
		_ = destFile.Close()
		return fmt.Errorf("sync destination file: %w", err)
	}
	if err := destFile.Close(); err != nil {
		return fmt.Errorf("close destination file: %w", err)
	}
	return nil
}

// copyWithContext copies source into dest while checking for context
// cancellation between chunks.
func copyWithContext(ctx context.Context, dest io.Writer, source io.Reader) error {
	buffer := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		bytesRead, readErr := source.Read(buffer)
		if bytesRead > 0 {
			if _, writeErr := dest.Write(buffer[:bytesRead]); writeErr != nil {
				return writeErr
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

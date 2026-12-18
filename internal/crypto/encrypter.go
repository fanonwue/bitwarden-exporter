// Package crypto defines the encryption abstraction used by the exporter.
package crypto

import "context"

// Encrypter transforms a plaintext export archive at sourcePath into a
// destination file at destPath.
//
// File paths (rather than io.Reader/io.Writer) are used intentionally so the
// same interface works cleanly for both in-process Go implementations (such as
// filippo.io/age) and external CLI wrappers (such as `age` or `7z`).
type Encrypter interface {
	// Encrypt processes sourcePath and writes the resulting file to destPath.
	Encrypt(ctx context.Context, sourcePath, destPath string) error

	// Extension returns the extra filename suffix added by this encrypter
	// (for example ".age" or ".7z"), or "" if the original ".zip" extension
	// should be preserved unchanged.
	Extension() string
}

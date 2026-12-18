// Package workspace manages an isolated, short-lived staging directory for a
// single backup run. Because `bw export --format zip` writes an unencrypted
// archive to disk, this package prefers Linux's RAM-backed /dev/shm when
// available and cleans up all staging files when the run finishes.
package workspace

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const linuxShmDir = "/dev/shm"

// Workspace holds paths inside an ephemeral directory dedicated to one export.
type Workspace struct {
	// Dir is the root temporary directory (mode 0700).
	Dir string

	// BWAppDataDir is passed as BITWARDENCLI_APPDATA_DIR when --rm is enabled so
	// the bw CLI stores its session/config state isolated from any user profile.
	BWAppDataDir string
}

// New creates a new private (0700) staging workspace.
// If baseDir is empty, /dev/shm is used when available and writable so that
// unencrypted vault exports stay in RAM rather than hitting persistent storage.
func New(baseDir string) (*Workspace, error) {
	parent := baseDir
	if parent == "" {
		parent = defaultBaseDir()
	}

	dir, err := os.MkdirTemp(parent, "bitwarden-exporter-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace in %q: %w", parent, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("restrict workspace permissions: %w", err)
	}

	appData := filepath.Join(dir, "bw-appdata")
	if err := os.Mkdir(appData, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("create bw appdata dir: %w", err)
	}

	return &Workspace{
		Dir:          dir,
		BWAppDataDir: appData,
	}, nil
}

// ExportPath returns the path where `bw export --format zip` writes its
// unencrypted archive before encryption.
func (w *Workspace) ExportPath() string {
	return filepath.Join(w.Dir, "export.zip")
}

// Cleanup overwrites regular files in the workspace with zeroes (best-effort)
// and deletes the entire directory tree.
func (w *Workspace) Cleanup() error {
	if w == nil || w.Dir == "" {
		return nil
	}

	// Best-effort zeroing before unlink. On tmpfs this immediately releases
	// plaintext pages; on persistent filesystems it adds defense-in-depth.
	_ = filepath.WalkDir(w.Dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		zeroFile(path)
		return nil
	})

	if err := os.RemoveAll(w.Dir); err != nil {
		return fmt.Errorf("remove workspace %q: %w", w.Dir, err)
	}
	return nil
}

func defaultBaseDir() string {
	info, err := os.Stat(linuxShmDir)
	if err == nil && info.IsDir() {
		// Verify we can actually create files in /dev/shm (container configs
		// can occasionally mount it read-only or omit it).
		if probe, err := os.CreateTemp(linuxShmDir, ".bw-probe-*"); err == nil {
			name := probe.Name()
			_ = probe.Close()
			_ = os.Remove(name)
			return linuxShmDir
		}
	}
	return os.TempDir()
}

func zeroFile(path string) {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.Size() <= 0 {
		return
	}

	zeros := make([]byte, 32*1024)
	remaining := info.Size()
	for remaining > 0 {
		chunk := int64(len(zeros))
		if remaining < chunk {
			chunk = remaining
		}
		if _, err := file.Write(zeros[:chunk]); err != nil {
			return
		}
		remaining -= chunk
	}
}

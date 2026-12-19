// Package exporter coordinates the end-to-end Bitwarden vault backup flow:
// isolated workspace creation, bw CLI export, encryption, atomic output write,
// and guaranteed cleanup.
package exporter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"bitwarden-exporter/internal/bw"
	"bitwarden-exporter/internal/config"
	"bitwarden-exporter/internal/crypto"
	"bitwarden-exporter/internal/workspace"
)

// ErrNilEncrypter is returned by New when no Encrypter is supplied.
var ErrNilEncrypter = errors.New("encrypter must not be nil")

const (
	logoutTimeout          = 10 * time.Second
	defaultBitwardenServer = "https://vault.bitwarden.com"
)

// VaultClient is the subset of Bitwarden CLI operations required by Exporter.
type VaultClient interface {
	Status(ctx context.Context) (bw.Status, error)
	ConfigureServer(ctx context.Context, serverURL string) error
	LoginAPIKey(ctx context.Context, clientID, clientSecret string) error
	Unlock(ctx context.Context, password string) (string, error)
	Sync(ctx context.Context, session string) error
	ExportZip(ctx context.Context, session, outputPath string) error
	Logout(ctx context.Context) error
}

// Exporter runs a single vault backup using a pluggable Encrypter.
type Exporter struct {
	config    config.Config
	encrypter crypto.Encrypter
	logger    *slog.Logger

	// newClient and now are overridable hooks for deterministic unit tests.
	newClient func(bwPath, appDataDir string) VaultClient
	now       func() time.Time
}

// New creates an Exporter with the given configuration, Encrypter, and logger.
func New(config config.Config, encrypter crypto.Encrypter, logger *slog.Logger) (*Exporter, error) {
	if encrypter == nil {
		return nil, ErrNilEncrypter
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Exporter{
		config:    config,
		encrypter: encrypter,
		logger:    logger,
		newClient: func(bwPath, appDataDir string) VaultClient {
			return bw.NewClient(bwPath, appDataDir)
		},
		now: time.Now,
	}, nil
}

// Run executes the full backup flow and returns the final output file path.
func (e *Exporter) Run(ctx context.Context) (finalPath string, retErr error) {
	staging, err := workspace.New(e.config.WorkDir)
	if err != nil {
		return "", err
	}
	defer func() {
		if cleanErr := staging.Cleanup(); cleanErr != nil {
			e.logger.Warn("failed to clean up workspace", "dir", staging.Dir, "error", cleanErr)
			if retErr == nil {
				retErr = cleanErr
			}
		}
	}()

	appDataDir := ""
	if e.config.RM {
		appDataDir = staging.BWAppDataDir
	}
	client := e.newClient(e.config.BWPath, appDataDir)

	e.logger.Info("checking Bitwarden login status")
	status, err := client.Status(ctx)
	if err != nil {
		return "", err
	}

	if status.IsLoggedIn() {
		e.logger.Info("already logged in, skipping login", "status", status.Status)
		if e.config.Server != "" && !sameServerURL(status.ServerURL, e.config.Server) {
			return "", fmt.Errorf("already logged in to %q, cannot configure server %q (log out first or use --rm)", status.ServerURL, e.config.Server)
		}
	} else {
		if e.config.Server != "" {
			e.logger.Info("configuring Bitwarden server", "server", e.config.Server)
			if err := client.ConfigureServer(ctx, e.config.Server); err != nil {
				return "", err
			}
		}

		e.logger.Info("logging in via API key")
		if err := client.LoginAPIKey(ctx, e.config.ClientID, e.config.ClientSecret); err != nil {
			return "", err
		}
		if e.config.SaveLogin {
			e.logger.Info("keeping Bitwarden login session (--save-login)")
		} else {
			defer func() {
				// Use a fresh short-lived context so logout still runs even if the main
				// context was canceled by SIGINT/SIGTERM.
				logoutCtx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
				defer cancel()
				if err := client.Logout(logoutCtx); err != nil {
					e.logger.Warn("bw logout failed", "error", err)
				}
			}()
		}
	}

	e.logger.Info("unlocking vault")
	session, err := client.Unlock(ctx, e.config.Password)
	if err != nil {
		return "", err
	}

	e.logger.Info("syncing vault")
	if err := client.Sync(ctx, session); err != nil {
		return "", err
	}

	exportPath := staging.ExportPath()
	e.logger.Info("exporting individual vault as zip")
	if err := client.ExportZip(ctx, session, exportPath); err != nil {
		return "", err
	}

	if err := os.MkdirAll(e.config.OutputDir, 0o700); err != nil {
		return "", fmt.Errorf("create output directory %q: %w", e.config.OutputDir, err)
	}

	timestamp := e.now().UTC().Format("20060102-150405Z")
	fileName := fmt.Sprintf("bitwarden-backup-%s.zip%s", timestamp, e.encrypter.Extension())
	finalPath = filepath.Join(e.config.OutputDir, fileName)

	// Write into a hidden temporary file in the destination directory first,
	// then atomically rename so a crash never leaves a half-written backup.
	tempFile, err := os.CreateTemp(e.config.OutputDir, "."+fileName+".*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary output file: %w", err)
	}
	tempPath := tempFile.Name()
	_ = tempFile.Close()
	defer func() {
		if tempPath != "" {
			_ = os.Remove(tempPath)
		}
	}()

	e.logger.Info("writing export via encrypter", "encrypter", encrypterName(e.encrypter), "extension", e.encrypter.Extension())
	if err := e.encrypter.Encrypt(ctx, exportPath, tempPath); err != nil {
		return "", fmt.Errorf("encrypt export: %w", err)
	}

	if err := os.Rename(tempPath, finalPath); err != nil {
		return "", fmt.Errorf("finalize backup file: %w", err)
	}
	tempPath = "" // Prevent defer from removing the finalized file.

	return finalPath, nil
}

func encrypterName(encrypter crypto.Encrypter) string {
	t := reflect.TypeOf(encrypter)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Name() != "" {
		return t.Name()
	}
	return t.String()
}

func sameServerURL(current, desired string) bool {
	if strings.TrimSpace(current) == "" {
		current = defaultBitwardenServer
	}
	current = strings.TrimRight(strings.TrimSpace(current), "/")
	desired = strings.TrimRight(strings.TrimSpace(desired), "/")
	return strings.EqualFold(current, desired)
}

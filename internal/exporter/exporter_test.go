package exporter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"bitwarden-exporter/internal/config"
	"bitwarden-exporter/internal/crypto"
)

type fakeVaultClient struct {
	steps     []string
	exportErr error
	payload   []byte
	workDir   string
}

func (f *fakeVaultClient) ConfigureServer(_ context.Context, serverURL string) error {
	f.steps = append(f.steps, "config:"+serverURL)
	return nil
}

func (f *fakeVaultClient) LoginAPIKey(_ context.Context, _, _ string) error {
	f.steps = append(f.steps, "login")
	return nil
}

func (f *fakeVaultClient) Unlock(_ context.Context, _ string) (string, error) {
	f.steps = append(f.steps, "unlock")
	return "mock-session", nil
}

func (f *fakeVaultClient) Sync(_ context.Context, _ string) error {
	f.steps = append(f.steps, "sync")
	return nil
}

func (f *fakeVaultClient) ExportZip(_ context.Context, _, outputPath string) error {
	f.steps = append(f.steps, "export")
	f.workDir = filepath.Dir(outputPath)
	if f.exportErr != nil {
		return f.exportErr
	}
	return os.WriteFile(outputPath, f.payload, 0o600)
}

func (f *fakeVaultClient) Logout(_ context.Context) error {
	f.steps = append(f.steps, "logout")
	return nil
}

func TestExporterRunSuccess(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{payload: []byte("PK\x03\x04test-vault-zip")}

	config := config.Config{
		Server:       "https://vault.bitwarden.eu",
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(config, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }
	vaultExporter.now = func() time.Time { return time.Date(2026, 12, 18, 17, 30, 0, 0, time.UTC) }

	actualPath, err := vaultExporter.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	wantPath := filepath.Join(outputDir, "bitwarden-backup-20261218-173000Z.zip")
	if actualPath != wantPath {
		t.Fatalf("output path = %q, want %q", actualPath, wantPath)
	}

	wantSteps := []string{
		"config:https://vault.bitwarden.eu",
		"login",
		"unlock",
		"sync",
		"export",
		"logout",
	}
	if !slices.Equal(fakeClient.steps, wantSteps) {
		t.Fatalf("steps = %v, want %v", fakeClient.steps, wantSteps)
	}

	actualBytes, err := os.ReadFile(actualPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(actualBytes, fakeClient.payload) {
		t.Fatalf("output bytes = %q, want %q", actualBytes, fakeClient.payload)
	}

	// Verify temporary staging workspace was completely removed.
	if _, err := os.Stat(fakeClient.workDir); !os.IsNotExist(err) {
		t.Fatalf("expected staging workspace %q to be deleted, stat err = %v", fakeClient.workDir, err)
	}
}

func TestExporterLogsOutAndCleansUpOnExportFailure(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{exportErr: errors.New("boom")}

	config := config.Config{
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(config, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

	if _, err := vaultExporter.Run(context.Background()); err == nil {
		t.Fatal("expected error from Run(), got nil")
	}

	// Logout must still have been called even after ExportZip failed.
	if !slices.Contains(fakeClient.steps, "logout") {
		t.Fatalf("expected logout to run on failure, steps = %v", fakeClient.steps)
	}
	if _, err := os.Stat(fakeClient.workDir); !os.IsNotExist(err) {
		t.Fatalf("expected staging workspace %q to be deleted on failure", fakeClient.workDir)
	}
}

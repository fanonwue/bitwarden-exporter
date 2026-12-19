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
	"strings"
	"testing"
	"time"

	"bitwarden-exporter/internal/bw"
	"bitwarden-exporter/internal/config"
	"bitwarden-exporter/internal/crypto"
)

var errExportBoom = errors.New("boom")

type fakeVaultClient struct {
	status    bw.Status
	statusErr error
	steps     []string
	exportErr error
	payload   []byte
	workDir   string
}

func (f *fakeVaultClient) Status(_ context.Context) (bw.Status, error) {
	f.steps = append(f.steps, "status")
	if f.statusErr != nil {
		return bw.Status{}, f.statusErr
	}
	if f.status.Status == "" {
		return bw.Status{Status: "unauthenticated"}, nil
	}
	return f.status, nil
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

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	vaultExporter, err := New(config, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	var gotAppDataDir string
	vaultExporter.newClient = func(_, appDataDir string) VaultClient {
		gotAppDataDir = appDataDir
		return fakeClient
	}
	vaultExporter.now = func() time.Time { return time.Date(2026, 12, 18, 17, 30, 0, 0, time.UTC) }

	actualPath, err := vaultExporter.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if gotAppDataDir != "" {
		t.Fatalf("appDataDir = %q, want empty when RM is false", gotAppDataDir)
	}

	wantPath := filepath.Join(outputDir, "bitwarden-backup-20261218-173000Z.zip")
	if actualPath != wantPath {
		t.Fatalf("output path = %q, want %q", actualPath, wantPath)
	}

	wantSteps := []string{
		"status",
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
	if logOutput := logBuf.String(); !strings.Contains(logOutput, `msg="writing export via encrypter" encrypter=NoEncrypt extension=""`) {
		t.Fatalf("log output missing encrypter name and extension:\n%s", logOutput)
	}
}

func TestExporterLogsOutAndCleansUpOnExportFailure(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{exportErr: errExportBoom}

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

	if _, err := vaultExporter.Run(context.Background()); !errors.Is(err, errExportBoom) {
		t.Fatalf("Run() error = %v, want %v", err, errExportBoom)
	}

	// Logout must still have been called even after ExportZip failed.
	if !slices.Contains(fakeClient.steps, "logout") {
		t.Fatalf("expected logout to run on failure, steps = %v", fakeClient.steps)
	}
	if _, err := os.Stat(fakeClient.workDir); !os.IsNotExist(err) {
		t.Fatalf("expected staging workspace %q to be deleted on failure", fakeClient.workDir)
	}
}

func TestExporterRMFlagSetsAppDataDir(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{payload: []byte("zip")}

	cfg := config.Config{
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
		RM:           true,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	var gotAppDataDir string
	vaultExporter.newClient = func(_, appDataDir string) VaultClient {
		gotAppDataDir = appDataDir
		return fakeClient
	}

	if _, err := vaultExporter.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if gotAppDataDir == "" {
		t.Fatal("expected non-empty appDataDir when RM is true")
	}
	if filepath.Dir(gotAppDataDir) != fakeClient.workDir {
		t.Fatalf("appDataDir = %q, expected inside workspace %q", gotAppDataDir, fakeClient.workDir)
	}
}

func TestExporterSkipsLoginWhenAlreadyLoggedIn(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{
		status:  bw.Status{ServerURL: "https://vault.bitwarden.eu", Status: "locked"},
		payload: []byte("zip"),
	}

	cfg := config.Config{
		Server:       "https://vault.bitwarden.eu/",
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

	if _, err := vaultExporter.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	wantSteps := []string{
		"status",
		"unlock",
		"sync",
		"export",
	}
	if !slices.Equal(fakeClient.steps, wantSteps) {
		t.Fatalf("steps = %v, want %v", fakeClient.steps, wantSteps)
	}
}

func TestExporterDoesNotLogOutOnFailureWhenAlreadyLoggedIn(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{
		status:    bw.Status{ServerURL: "https://vault.bitwarden.eu", Status: "unlocked"},
		exportErr: errExportBoom,
	}

	cfg := config.Config{
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

	if _, err := vaultExporter.Run(context.Background()); !errors.Is(err, errExportBoom) {
		t.Fatalf("Run() error = %v, want %v", err, errExportBoom)
	}

	if slices.Contains(fakeClient.steps, "logout") {
		t.Fatalf("expected logout to be skipped when already logged in, steps = %v", fakeClient.steps)
	}
	if _, err := os.Stat(fakeClient.workDir); !os.IsNotExist(err) {
		t.Fatalf("expected staging workspace %q to be deleted on failure", fakeClient.workDir)
	}
}

func TestExporterSaveLoginSkipsLogout(t *testing.T) {
	t.Run("skips logout on success after authenticating", func(t *testing.T) {
		outputDir := filepath.Join(t.TempDir(), "backups")
		workParent := t.TempDir()
		fakeClient := &fakeVaultClient{payload: []byte("zip")}

		cfg := config.Config{
			ClientID:     "user.id",
			ClientSecret: "secret",
			Password:     "master-pw",
			OutputDir:    outputDir,
			BWPath:       "bw",
			WorkDir:      workParent,
			SaveLogin:    true,
		}

		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

		if _, err := vaultExporter.Run(context.Background()); err != nil {
			t.Fatalf("Run() error: %v", err)
		}

		wantSteps := []string{"status", "login", "unlock", "sync", "export"}
		if !slices.Equal(fakeClient.steps, wantSteps) {
			t.Fatalf("steps = %v, want %v", fakeClient.steps, wantSteps)
		}
	})

	t.Run("skips logout on export failure when SaveLogin is true", func(t *testing.T) {
		outputDir := filepath.Join(t.TempDir(), "backups")
		workParent := t.TempDir()
		fakeClient := &fakeVaultClient{exportErr: errExportBoom}

		cfg := config.Config{
			ClientID:     "user.id",
			ClientSecret: "secret",
			Password:     "master-pw",
			OutputDir:    outputDir,
			BWPath:       "bw",
			WorkDir:      workParent,
			SaveLogin:    true,
		}

		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

		if _, err := vaultExporter.Run(context.Background()); !errors.Is(err, errExportBoom) {
			t.Fatalf("Run() error = %v, want %v", err, errExportBoom)
		}
		if slices.Contains(fakeClient.steps, "logout") {
			t.Fatalf("expected logout to be skipped with SaveLogin, steps = %v", fakeClient.steps)
		}
	})
}

func TestExporterErrorsOnServerMismatchWhenAlreadyLoggedIn(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "backups")
	workParent := t.TempDir()
	fakeClient := &fakeVaultClient{
		status: bw.Status{ServerURL: "https://vault.bitwarden.com", Status: "locked"},
	}

	cfg := config.Config{
		Server:       "https://vault.bitwarden.eu",
		ClientID:     "user.id",
		ClientSecret: "secret",
		Password:     "master-pw",
		OutputDir:    outputDir,
		BWPath:       "bw",
		WorkDir:      workParent,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultExporter, err := New(cfg, crypto.NoEncrypt{}, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	vaultExporter.newClient = func(_, _ string) VaultClient { return fakeClient }

	if _, err := vaultExporter.Run(context.Background()); err == nil {
		t.Fatal("expected server mismatch error, got nil")
	}
	if !slices.Equal(fakeClient.steps, []string{"status"}) {
		t.Fatalf("steps = %v, want [status]", fakeClient.steps)
	}
}

func TestEncrypterName(t *testing.T) {
	if got := encrypterName(crypto.NoEncrypt{}); got != "NoEncrypt" {
		t.Fatalf("encrypterName(NoEncrypt{}) = %q, want %q", got, "NoEncrypt")
	}
	if got := encrypterName(&crypto.SevenZip{}); got != "SevenZip" {
		t.Fatalf("encrypterName(&SevenZip{}) = %q, want %q", got, "SevenZip")
	}
}

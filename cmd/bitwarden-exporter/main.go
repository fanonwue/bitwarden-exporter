// Command bitwarden-exporter exports an individual Bitwarden vault (including
// attachments as a ZIP archive) for unattended cron/container backups.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"bitwarden-exporter/internal/config"
	"bitwarden-exporter/internal/crypto"
	"bitwarden-exporter/internal/exporter"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	loadedConfig, err := config.Load(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		logger.Error("configuration error", "error", err)
		os.Exit(1)
	}

	// Cancel gracefully on SIGINT/SIGTERM so deferred bw logout and workspace
	// cleanup still run before the process exits.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Encryption is currently a no-op; swap crypto.NoEncrypt{} for a real
	// crypto.Encrypter implementation (e.g. age or 7z) when ready.
	vaultExporter, err := exporter.New(loadedConfig, crypto.NoEncrypt{}, logger)
	if err != nil {
		logger.Error("failed to initialize exporter", "error", err)
		os.Exit(1)
	}

	outputPath, err := vaultExporter.Run(ctx)
	if err != nil {
		logger.Error("vault export failed", "error", err)
		os.Exit(1)
	}

	logger.Info("vault export completed", "output", outputPath)
}

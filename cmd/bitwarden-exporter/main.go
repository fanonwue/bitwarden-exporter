// Command bitwarden-exporter exports an individual Bitwarden vault (including
// attachments as a ZIP archive) for unattended cron/container backups.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/fanonwue/goutils/buildinfo"

	"bitwarden-exporter/internal/config"
	"bitwarden-exporter/internal/crypto"
	"bitwarden-exporter/internal/exporter"
)

func version() string {
	if ts := buildinfo.RawTimestamp(); ts != "" {
		return ts
	}
	return "unknown"
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	loadedConfig, err := config.Load(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		if errors.Is(err, config.ErrVersion) {
			fmt.Fprintln(os.Stdout, version())
			os.Exit(0)
		}
		logger.Error("configuration error", "error", err)
		os.Exit(1)
	}

	// Cancel gracefully on SIGINT/SIGTERM so deferred bw logout and workspace
	// cleanup still run before the process exits.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var encrypter crypto.Encrypter
	switch loadedConfig.Encrypt {
	case "":
		encrypter = crypto.NoEncrypt{}
	case "7z":
		encrypter, err = crypto.NewSevenZip(loadedConfig.BackupPassword)
		if err != nil {
			logger.Error("failed to initialize 7z encrypter", "error", err)
			os.Exit(1)
		}
	default:
		logger.Error("unsupported encryption mode", "encrypt", loadedConfig.Encrypt)
		os.Exit(1)
	}

	vaultExporter, err := exporter.New(loadedConfig, encrypter, logger)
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

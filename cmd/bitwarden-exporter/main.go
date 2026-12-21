// Command bw-export exports an individual Bitwarden vault (including
// attachments as a ZIP archive) for unattended cron/container backups.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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

func printUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage: bw-export <command> [--flag=value ...]")
	fmt.Fprintln(out, "\nCommands:")
	fmt.Fprintln(out, "  run      Export the Bitwarden vault")
	fmt.Fprintln(out, "  version  Print version information and exit")
	fmt.Fprintln(out, "\nUse \"bw-export <command> --help\" for more information about a command.")
}

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

func execute(args []string, stdout, stderr io.Writer) int {
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if len(args) == 0 {
		printUsage(stderr)
		return 0
	}

	switch args[0] {
	case "run":
		return runExport(args[1:], stderr, logger)
	case "version":
		return runVersion(args[1:], stdout, stderr, logger)
	case "help", "-h", "--help":
		printUsage(stderr)
		return 0
	default:
		logger.Error("unknown subcommand", "command", args[0])
		printUsage(stderr)
		return 1
	}
}

func runVersion(args []string, stdout, stderr io.Writer, logger *slog.Logger) int {
	flagSet := flag.NewFlagSet("bw-export version", flag.ContinueOnError)
	flagSet.SetOutput(stderr)
	flagSet.Usage = func() {
		fmt.Fprintln(stderr, "Usage: bw-export version")
		fmt.Fprintln(stderr, "Print version information and exit.")
	}
	if err := flagSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if flagSet.NArg() > 0 {
		logger.Error("unexpected arguments", "command", "version", "args", flagSet.Args())
		return 1
	}
	fmt.Fprintln(stdout, version())
	return 0
}

func runExport(args []string, stderr io.Writer, logger *slog.Logger) int {
	loadedConfig, err := config.Load(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		logger.Error("configuration error", "error", err)
		return 1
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
			return 1
		}
	case "gpg":
		encrypter, err = crypto.NewGPG(loadedConfig.BackupKey, loadedConfig.BackupPassword)
		if err != nil {
			logger.Error("failed to initialize gpg encrypter", "error", err)
			return 1
		}
	default:
		logger.Error("unsupported encryption mode", "encrypt", loadedConfig.Encrypt)
		return 1
	}

	vaultExporter, err := exporter.New(loadedConfig, encrypter, logger)
	if err != nil {
		logger.Error("failed to initialize exporter", "error", err)
		return 1
	}

	outputPath, err := vaultExporter.Run(ctx)
	if err != nil {
		logger.Error("vault export failed", "error", err)
		return 1
	}

	logger.Info("vault export completed", "output", outputPath)
	return 0
}

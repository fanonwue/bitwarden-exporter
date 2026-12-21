// Package config loads runtime settings and credentials from flags,
// environment variables, optional secret files (for Docker secrets), and
// interactive terminal prompts when running attached to a TTY.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// Sentinel errors returned for invalid configuration or empty secret input.
var (
	ErrSaveLoginWithRM   = errors.New("--save-login cannot be used together with --rm (temporary appdata directory is removed on exit)")
	ErrEmptyStdin        = errors.New("password read from stdin is empty")
	ErrEmptySecretFile   = errors.New("secret file is empty")
	ErrEmptyBackupKey    = errors.New("backup public key must not be empty")
	ErrBackupKeyConflict = errors.New("--backup-key and --backup-key-file cannot be used together")
)

// Hooks overridden in tests to simulate interactive/non-interactive terminals
// and piped stdin input.
var (
	isInteractive = func() bool {
		return isTerminal(os.Stdin)
	}
	promptForPassword = func(output io.Writer, prompt string) (string, error) {
		return readTerminalPassword(os.Stdin, output, prompt)
	}
	stdinReader io.Reader = os.Stdin
)

// Config holds all settings needed to perform a single vault export.
type Config struct {
	// Server is the Bitwarden base URL (for example "https://vault.bitwarden.eu").
	// If empty, the bw CLI default (https://vault.bitwarden.com) is used.
	Server string

	// ClientID and ClientSecret are the Bitwarden Personal API Key credentials
	// used for non-interactive login without 2FA prompts.
	ClientID     string
	ClientSecret string

	// Password is the vault master password, used solely to unlock the vault
	// after API key login.
	Password string

	// OutputDir is the directory where timestamped export files are written.
	OutputDir string

	// BWPath is the name or path of the Bitwarden CLI binary.
	BWPath string

	// WorkDir optionally overrides the parent directory used for temporary
	// unencrypted staging files. When empty, workspace prefers /dev/shm.
	WorkDir string

	// Encrypt selects the backup encryption mode ("" for none, "7z" for 7-Zip,
	// "gpg" for GnuPG).
	Encrypt string

	// BackupPassword is the passphrase used for 7z encryption or GPG symmetric
	// fallback when BackupKey is empty.
	BackupPassword string

	// BackupKey is the ASCII-armored or binary OpenPGP public key used for GPG
	// asymmetric encryption. When empty in gpg mode, symmetric encryption is used.
	BackupKey string

	// RM isolates bw CLI state in a temporary directory via
	// BITWARDENCLI_APPDATA_DIR and removes it when the export finishes.
	RM bool

	// SaveLogin keeps the bw CLI login session after the export completes
	// instead of running `bw logout` when the exporter authenticated itself.
	SaveLogin bool
}

// Load parses configuration from environment variables and CLI flags.
// Non-secret options may be set via either env vars or flags (flags win).
// API credentials and the vault master password are read only from environment
// variables, *_FILE paths, stdin, or an interactive prompt so they never appear
// in process lists. When encryption is enabled via --encrypt=7z/gpg (or
// BW_ENCRYPT=7z/gpg):
//   - For gpg, a public key supplied via --backup-key=<key>,
//     --backup-key-file=<path>, BW_BACKUP_KEY, or BW_BACKUP_KEY_FILE enables
//     asymmetric encryption; otherwise GPG falls back to symmetric encryption.
//   - For 7z or symmetric gpg, the backup password may be supplied via
//     --backup-password=<password> (discouraged for security),
//     BW_BACKUP_PASSWORD, BW_BACKUP_PASSWORD_FILE, or an interactive prompt.
func Load(args []string, usageOut io.Writer) (Config, error) {
	if usageOut == nil {
		usageOut = io.Discard
	}
	flagSet := flag.NewFlagSet("bw-export run", flag.ContinueOnError)
	flagSet.SetOutput(usageOut)

	config := Config{
		Server:    strings.TrimSpace(os.Getenv("BW_SERVER")),
		OutputDir: envOrDefault("OUTPUT_DIR", "./backups"),
		BWPath:    envOrDefault("BW_PATH", "bw"),
		WorkDir:   strings.TrimSpace(os.Getenv("WORK_DIR")),
		Encrypt:   strings.TrimSpace(os.Getenv("BW_ENCRYPT")),
	}

	var passwordFromStdin bool
	var backupKeyFile string
	flagSet.StringVar(&config.Server, "server", config.Server, "Bitwarden server URL (env: BW_SERVER, e.g. --server=https://vault.bitwarden.eu)")
	flagSet.StringVar(&config.OutputDir, "output-dir", config.OutputDir, "Directory for exported backup files (env: OUTPUT_DIR)")
	flagSet.StringVar(&config.BWPath, "bw-path", config.BWPath, "Path to the bw CLI binary (env: BW_PATH)")
	flagSet.StringVar(&config.WorkDir, "work-dir", config.WorkDir, "Parent directory for temporary files; defaults to /dev/shm if available (env: WORK_DIR)")
	flagSet.StringVar(&config.Encrypt, "encrypt", config.Encrypt, "Encrypt backup archive using the given mode: 7z, gpg (env: BW_ENCRYPT, default: none)")
	flagSet.StringVar(&config.BackupKey, "backup-key", "", "Public key for GPG asymmetric encryption (env: BW_BACKUP_KEY / BW_BACKUP_KEY_FILE; overrides env)")
	flagSet.StringVar(&backupKeyFile, "backup-key-file", "", "Path to a file containing the public key for GPG asymmetric encryption (overrides env)")
	flagSet.StringVar(&config.BackupPassword, "backup-password", "", "Backup archive password for --encrypt=7z or symmetric --encrypt=gpg (env: BW_BACKUP_PASSWORD / BW_BACKUP_PASSWORD_FILE; insecure on CLI)")
	flagSet.BoolVar(&passwordFromStdin, "password-stdin", false, "Read the Bitwarden master password from stdin (one line)")
	flagSet.BoolVar(&config.RM, "rm", false, "Set BITWARDENCLI_APPDATA_DIR to a temporary directory for bw CLI state and remove it on exit")
	flagSet.BoolVar(&config.SaveLogin, "save-login", true, "Keep the bw CLI login session after exit instead of running bw logout (disabled automatically when --rm is set)")
	flagSet.Usage = func() {
		fmt.Fprintln(usageOut, "Usage: bw-export run [--flag=value ...]")
		fmt.Fprintln(usageOut, "Pass values using --flag=value (default convention; e.g. --encrypt=7z --output-dir=/backups).")
		fmt.Fprintln(usageOut, "\nRequired secrets (via environment variables or *_FILE for Docker secrets):")
		fmt.Fprintln(usageOut, "  BW_CLIENTID / BW_CLIENTID_FILE")
		fmt.Fprintln(usageOut, "  BW_CLIENTSECRET / BW_CLIENTSECRET_FILE")
		fmt.Fprintln(usageOut, "  BW_PASSWORD / BW_PASSWORD_FILE (or --password-stdin, or prompted on a TTY)")
		fmt.Fprintln(usageOut, "\nEncryption options:")
		fmt.Fprintln(usageOut, "  For --encrypt=gpg / BW_ENCRYPT=gpg (asymmetric, preferred):")
		fmt.Fprintln(usageOut, "    BW_BACKUP_KEY / BW_BACKUP_KEY_FILE (or --backup-key=<key> / --backup-key-file=<path>)")
		fmt.Fprintln(usageOut, "    If no public key is provided, GPG falls back to symmetric encryption.")
		fmt.Fprintln(usageOut, "  For --encrypt=7z / BW_ENCRYPT=7z or symmetric --encrypt=gpg:")
		fmt.Fprintln(usageOut, "    BW_BACKUP_PASSWORD / BW_BACKUP_PASSWORD_FILE (or --backup-password=<password>, or prompted on a TTY)")
		fmt.Fprintln(usageOut, "    Security note: --backup-password=<password> exposes the password in process lists")
		fmt.Fprintln(usageOut, "    (ps / /proc) and shell history. Prefer BW_BACKUP_PASSWORD, BW_BACKUP_PASSWORD_FILE,")
		fmt.Fprintln(usageOut, "    or the interactive prompt.")
		fmt.Fprintln(usageOut, "\nFlags:")
		flagSet.PrintDefaults()
	}

	if err := flagSet.Parse(args); err != nil {
		return Config{}, err
	}
	config.Encrypt = strings.ToLower(strings.TrimSpace(config.Encrypt))

	backupKeySet := false
	backupKeyFileSet := false
	backupPasswordSet := false
	saveLoginSet := false
	flagSet.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "backup-key":
			backupKeySet = true
		case "backup-key-file":
			backupKeyFileSet = true
		case "backup-password":
			backupPasswordSet = true
		case "save-login":
			saveLoginSet = true
		}
	})
	if backupKeySet && backupKeyFileSet {
		return Config{}, ErrBackupKeyConflict
	}
	if config.RM && !saveLoginSet {
		config.SaveLogin = false
	}

	var err error
	if config.ClientID, err = readSecret("BW_CLIENTID", "BW_CLIENTID_FILE", false); err != nil {
		return Config{}, err
	}
	if config.ClientSecret, err = readSecret("BW_CLIENTSECRET", "BW_CLIENTSECRET_FILE", false); err != nil {
		return Config{}, err
	}

	if passwordFromStdin {
		config.Password, err = readPasswordFromStdin(stdinReader)
		if err != nil {
			return Config{}, err
		}
	} else {
		if config.Password, err = readSecret("BW_PASSWORD", "BW_PASSWORD_FILE", false); err != nil {
			return Config{}, err
		}

		// Only prompt for the master password when the other required credentials
		// are already present and we are attached to an interactive terminal.
		if config.Password == "" && config.ClientID != "" && config.ClientSecret != "" && isInteractive() {
			password, promptErr := promptForPassword(usageOut, "Vault Password: ")
			if promptErr != nil {
				return Config{}, fmt.Errorf("read vault password interactively: %w", promptErr)
			}
			config.Password = password
		}
	}

	if config.Encrypt == "gpg" {
		switch {
		case backupKeyFileSet:
			if strings.TrimSpace(backupKeyFile) == "" {
				return Config{}, fmt.Errorf("--backup-key-file: %w", ErrEmptyBackupKey)
			}
			key, readErr := readSecretFile("--backup-key-file", backupKeyFile, true)
			if readErr != nil {
				return Config{}, readErr
			}
			config.BackupKey = key
		case backupKeySet:
			if strings.TrimSpace(config.BackupKey) == "" {
				return Config{}, ErrEmptyBackupKey
			}
		default:
			key, readErr := readSecret("BW_BACKUP_KEY", "BW_BACKUP_KEY_FILE", true)
			if readErr != nil {
				return Config{}, readErr
			}
			if strings.TrimSpace(key) != "" {
				config.BackupKey = key
			}
		}
	}

	needsBackupPassword := config.Encrypt == "7z" || (config.Encrypt == "gpg" && config.BackupKey == "")
	if needsBackupPassword && !backupPasswordSet {
		if config.BackupPassword, err = readSecret("BW_BACKUP_PASSWORD", "BW_BACKUP_PASSWORD_FILE", false); err != nil {
			return Config{}, err
		}
		if config.BackupPassword == "" && config.ClientID != "" && config.ClientSecret != "" && config.Password != "" && isInteractive() {
			backupPassword, promptErr := promptForPassword(usageOut, "Backup Password: ")
			if promptErr != nil {
				return Config{}, fmt.Errorf("read backup password interactively: %w", promptErr)
			}
			config.BackupPassword = backupPassword
		}
	}

	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

// Validate checks that all required settings and credentials are present.
func (c Config) Validate() error {
	var missing []string
	if c.ClientID == "" {
		missing = append(missing, "BW_CLIENTID (or BW_CLIENTID_FILE)")
	}
	if c.ClientSecret == "" {
		missing = append(missing, "BW_CLIENTSECRET (or BW_CLIENTSECRET_FILE)")
	}
	if c.Password == "" {
		missing = append(missing, "BW_PASSWORD (or BW_PASSWORD_FILE)")
	}
	if strings.TrimSpace(c.OutputDir) == "" {
		missing = append(missing, "OUTPUT_DIR")
	}
	if strings.TrimSpace(c.BWPath) == "" {
		missing = append(missing, "BW_PATH")
	}
	if c.RM && c.SaveLogin {
		return ErrSaveLoginWithRM
	}
	switch c.Encrypt {
	case "":
	case "7z":
		if c.BackupPassword == "" {
			missing = append(missing, "BW_BACKUP_PASSWORD (or BW_BACKUP_PASSWORD_FILE, or --backup-password=<password>)")
		}
	case "gpg":
		if c.BackupKey == "" && c.BackupPassword == "" {
			missing = append(missing, "BW_BACKUP_KEY / BW_BACKUP_KEY_FILE (or --backup-key=<key> / --backup-key-file=<path>) or BW_BACKUP_PASSWORD (or BW_BACKUP_PASSWORD_FILE, or --backup-password=<password>)")
		}
	default:
		return fmt.Errorf("unsupported encryption mode %q (supported: 7z, gpg)", c.Encrypt)
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required configuration: %s", strings.Join(missing, ", "))
	}
	return nil
}

// readPasswordFromStdin reads a single line from input (supporting both
// newline-terminated pipes like `echo pw | ...` and EOF-terminated input like
// `printf pw | ...`) and strips only trailing CR/LF characters.
func readPasswordFromStdin(input io.Reader) (string, error) {
	reader := bufio.NewReader(input)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	value := strings.TrimRight(line, "\r\n")
	if value == "" {
		return "", ErrEmptyStdin
	}
	return value, nil
}

// readSecretFile reads a secret from path. When raw is true, bytes are returned
// verbatim (preserving binary content such as non-armored OpenPGP public keys)
// and whitespace-only files are rejected. Otherwise, only trailing CR/LF line
// endings are stripped so leading/trailing spaces in passwords stay intact.
func readSecretFile(source, path string, raw bool) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s (%s): %w", source, path, err)
	}
	if raw {
		if len(bytes.TrimSpace(data)) == 0 {
			return "", fmt.Errorf("%s: %w", source, ErrEmptySecretFile)
		}
		return string(data), nil
	}
	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%s: %w", source, ErrEmptySecretFile)
	}
	return value, nil
}

// readSecret loads a secret from a file path specified in fileEnvName (standard
// Docker secrets convention), falling back to the raw envName variable.
// See readSecretFile for the raw flag semantics.
func readSecret(envName, fileEnvName string, raw bool) (string, error) {
	if path := strings.TrimSpace(os.Getenv(fileEnvName)); path != "" {
		return readSecretFile(fileEnvName, path, raw)
	}
	return os.Getenv(envName), nil
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

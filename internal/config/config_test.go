package config

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadInteractivePasswordPrompt(t *testing.T) {
	t.Run("prompts when interactive and password not provided", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")
		t.Setenv("BW_PASSWORD_FILE", "")

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		var prompts []string
		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, prompt string) (string, error) {
			prompts = append(prompts, prompt)
			return "prompted-secret", nil
		}

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !slices.Equal(prompts, []string{"Vault Password: "}) {
			t.Fatalf("prompts = %v, want %v", prompts, []string{"Vault Password: "})
		}
		if loaded.Password != "prompted-secret" {
			t.Fatalf("Password = %q, want %q", loaded.Password, "prompted-secret")
		}
	})

	t.Run("does not prompt when non-interactive", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")
		t.Setenv("BW_PASSWORD_FILE", "")

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		isInteractive = func() bool { return false }
		promptForPassword = func(_ io.Writer, _ string) (string, error) {
			t.Fatal("prompt should not be called in non-interactive mode")
			return "", nil
		}

		if _, err := Load(nil, io.Discard); err == nil {
			t.Fatal("expected missing password error in non-interactive mode")
		}
	})

	t.Run("does not prompt when password provided via file", func(t *testing.T) {
		secretPath := filepath.Join(t.TempDir(), "password.txt")
		if err := os.WriteFile(secretPath, []byte("file-secret\n"), 0o600); err != nil {
			t.Fatalf("write secret file: %v", err)
		}

		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")
		t.Setenv("BW_PASSWORD_FILE", secretPath)

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, _ string) (string, error) {
			t.Fatal("prompt should not be called when BW_PASSWORD_FILE is set")
			return "", nil
		}

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Password != "file-secret" {
			t.Fatalf("Password = %q, want %q", loaded.Password, "file-secret")
		}
	})

	t.Run("does not prompt if API credentials are also missing", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "")
		t.Setenv("BW_CLIENTSECRET", "")
		t.Setenv("BW_PASSWORD", "")
		t.Setenv("BW_PASSWORD_FILE", "")

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, _ string) (string, error) {
			t.Fatal("prompt should not be called when API credentials are missing")
			return "", nil
		}

		if _, err := Load(nil, io.Discard); err == nil {
			t.Fatal("expected error when credentials are missing")
		}
	})
}

func TestLoadPasswordStdin(t *testing.T) {
	t.Run("reads password with trailing newline", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "ignored-env-password")

		originalStdin := stdinReader
		t.Cleanup(func() { stdinReader = originalStdin })
		stdinReader = strings.NewReader(" piped-secret \r\n")

		loaded, err := Load([]string{"--password-stdin"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Password != " piped-secret " {
			t.Fatalf("Password = %q, want %q", loaded.Password, " piped-secret ")
		}
	})

	t.Run("reads password without trailing newline", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")

		originalStdin := stdinReader
		t.Cleanup(func() { stdinReader = originalStdin })
		stdinReader = strings.NewReader("eof-secret")

		loaded, err := Load([]string{"--password-stdin"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Password != "eof-secret" {
			t.Fatalf("Password = %q, want %q", loaded.Password, "eof-secret")
		}
	})

	t.Run("fails on empty stdin", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")

		originalStdin := stdinReader
		t.Cleanup(func() { stdinReader = originalStdin })
		stdinReader = strings.NewReader("\n")

		if _, err := Load([]string{"--password-stdin"}, io.Discard); !errors.Is(err, ErrEmptyStdin) {
			t.Fatalf("Load(--password-stdin) error = %v, want %v", err, ErrEmptyStdin)
		}
	})
}

func TestLoadEncrypt7z(t *testing.T) {
	t.Run("flag backup password overrides env", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_BACKUP_PASSWORD", "env-backup-pw")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		loaded, err := Load([]string{"--encrypt=7z", "--backup-password=flag-backup-pw"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Encrypt != "7z" {
			t.Fatalf("Encrypt = %q, want %q", loaded.Encrypt, "7z")
		}
		if loaded.BackupPassword != "flag-backup-pw" {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, "flag-backup-pw")
		}
	})

	t.Run("empty backup password flag does not fall back to env", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_BACKUP_PASSWORD", "env-backup-pw")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		if _, err := Load([]string{"--encrypt=7z", "--backup-password="}, io.Discard); err == nil {
			t.Fatal("expected error when --backup-password= is explicitly empty")
		}
	})

	t.Run("reads backup password from env", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_BACKUP_PASSWORD", "env-backup-pw")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		loaded, err := Load([]string{"--encrypt=7z"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.BackupPassword != "env-backup-pw" {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, "env-backup-pw")
		}
	})

	t.Run("reads backup password from file", func(t *testing.T) {
		secretPath := filepath.Join(t.TempDir(), "backup-pw.txt")
		if err := os.WriteFile(secretPath, []byte(" file-backup-pw \r\n"), 0o600); err != nil {
			t.Fatalf("write secret file: %v", err)
		}

		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_BACKUP_PASSWORD", "")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", secretPath)

		loaded, err := Load([]string{"--encrypt=7z"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.BackupPassword != " file-backup-pw " {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, " file-backup-pw ")
		}
	})

	t.Run("prompts for both vault and backup passwords when interactive", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "")
		t.Setenv("BW_PASSWORD_FILE", "")
		t.Setenv("BW_BACKUP_PASSWORD", "")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		var prompts []string
		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, prompt string) (string, error) {
			prompts = append(prompts, prompt)
			if prompt == "Vault Password: " {
				return "prompted-vault", nil
			}
			return "prompted-backup", nil
		}

		loaded, err := Load([]string{"--encrypt=7z"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		wantPrompts := []string{"Vault Password: ", "Backup Password: "}
		if !slices.Equal(prompts, wantPrompts) {
			t.Fatalf("prompts = %v, want %v", prompts, wantPrompts)
		}
		if loaded.Password != "prompted-vault" || loaded.BackupPassword != "prompted-backup" {
			t.Fatalf("got passwords (%q, %q), want (%q, %q)", loaded.Password, loaded.BackupPassword, "prompted-vault", "prompted-backup")
		}
	})

	t.Run("fails when backup password missing in non-interactive mode", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_BACKUP_PASSWORD", "")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		originalInteractive := isInteractive
		t.Cleanup(func() { isInteractive = originalInteractive })
		isInteractive = func() bool { return false }

		if _, err := Load([]string{"--encrypt=7z"}, io.Discard); err == nil {
			t.Fatal("expected error for missing backup password")
		}
	})

	t.Run("rejects unsupported encrypt mode", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		if _, err := Load([]string{"--encrypt=bogus"}, io.Discard); err == nil {
			t.Fatal("expected error for unsupported encrypt mode")
		}
	})

	t.Run("reads encrypt mode from BW_ENCRYPT", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_ENCRYPT", " 7Z ")
		t.Setenv("BW_BACKUP_PASSWORD", "env-backup-pw")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Encrypt != "7z" {
			t.Fatalf("Encrypt = %q, want %q", loaded.Encrypt, "7z")
		}
		if loaded.BackupPassword != "env-backup-pw" {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, "env-backup-pw")
		}
	})

	t.Run("encrypt flag overrides BW_ENCRYPT", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_ENCRYPT", "7z")
		t.Setenv("BW_BACKUP_PASSWORD", "")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")

		// Explicitly passing --encrypt= disables encryption despite BW_ENCRYPT=7z.
		loaded, err := Load([]string{"--encrypt="}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Encrypt != "" {
			t.Fatalf("Encrypt = %q, want empty string", loaded.Encrypt)
		}

		// Flag also overrides an invalid BW_ENCRYPT value.
		t.Setenv("BW_ENCRYPT", "bogus")
		t.Setenv("BW_BACKUP_PASSWORD", "env-backup-pw")
		loaded, err = Load([]string{"--encrypt=7z"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Encrypt != "7z" {
			t.Fatalf("Encrypt = %q, want %q", loaded.Encrypt, "7z")
		}
	})

	t.Run("rejects unsupported BW_ENCRYPT mode", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_ENCRYPT", "bogus")

		if _, err := Load(nil, io.Discard); err == nil {
			t.Fatal("expected error for unsupported BW_ENCRYPT mode")
		}
	})

	t.Run("help documents flag=value and backup-password security warning", func(t *testing.T) {
		var buf bytes.Buffer
		_, err := Load([]string{"--help"}, &buf)
		if !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("Load(--help) error = %v, want flag.ErrHelp", err)
		}
		help := buf.String()
		for _, want := range []string{"Usage: bw-export run", "--flag=value", "--encrypt=7z", "BW_ENCRYPT", "--backup-password=<password>", "process lists", "BITWARDENCLI_APPDATA_DIR", "save-login"} {
			if !strings.Contains(help, want) {
				t.Fatalf("help output missing %q:\n%s", want, help)
			}
		}
	})
}

func TestLoadRMFlag(t *testing.T) {
	t.Run("defaults to false", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.RM {
			t.Fatal("RM = true, want false by default")
		}
	})

	t.Run("sets RM true and SaveLogin false when --rm is passed", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		loaded, err := Load([]string{"--rm"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !loaded.RM {
			t.Fatal("RM = false, want true when --rm is passed")
		}
		if loaded.SaveLogin {
			t.Fatal("SaveLogin = true, want false when --rm is passed")
		}
	})
}

func TestLoadSaveLoginFlag(t *testing.T) {
	t.Run("defaults to true", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !loaded.SaveLogin {
			t.Fatal("SaveLogin = false, want true by default")
		}
	})

	t.Run("sets SaveLogin true when --save-login is passed", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		loaded, err := Load([]string{"--save-login"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !loaded.SaveLogin {
			t.Fatal("SaveLogin = false, want true when --save-login is passed")
		}
	})

	t.Run("allows combining --rm with --save-login=false", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		loaded, err := Load([]string{"--rm", "--save-login=false"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !loaded.RM || loaded.SaveLogin {
			t.Fatalf("got RM=%v SaveLogin=%v, want RM=true SaveLogin=false", loaded.RM, loaded.SaveLogin)
		}
	})

	t.Run("rejects combining --save-login with --rm", func(t *testing.T) {
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")

		if _, err := Load([]string{"--rm", "--save-login"}, io.Discard); !errors.Is(err, ErrSaveLoginWithRM) {
			t.Fatalf("Load(--rm, --save-login) error = %v, want %v", err, ErrSaveLoginWithRM)
		}
		if _, err := Load([]string{"--rm", "--save-login=true"}, io.Discard); !errors.Is(err, ErrSaveLoginWithRM) {
			t.Fatalf("Load(--rm, --save-login=true) error = %v, want %v", err, ErrSaveLoginWithRM)
		}
	})
}

func TestLoadEncryptGPG(t *testing.T) {
	baseEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("BW_CLIENTID", "user.test")
		t.Setenv("BW_CLIENTSECRET", "secret-test")
		t.Setenv("BW_PASSWORD", "vault-pw")
		t.Setenv("BW_ENCRYPT", "")
		t.Setenv("BW_BACKUP_KEY", "")
		t.Setenv("BW_BACKUP_KEY_FILE", "")
		t.Setenv("BW_BACKUP_PASSWORD", "")
		t.Setenv("BW_BACKUP_PASSWORD_FILE", "")
	}

	t.Run("reads public key from BW_BACKUP_KEY without prompting for password", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("BW_ENCRYPT", "gpg")
		t.Setenv("BW_BACKUP_KEY", "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n")

		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})
		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, prompt string) (string, error) {
			t.Fatalf("unexpected prompt %q when public key is set", prompt)
			return "", nil
		}

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.Encrypt != "gpg" {
			t.Fatalf("Encrypt = %q, want %q", loaded.Encrypt, "gpg")
		}
		if !strings.Contains(loaded.BackupKey, "BEGIN PGP PUBLIC KEY BLOCK") {
			t.Fatalf("BackupKey = %q, want armored key", loaded.BackupKey)
		}
		if loaded.BackupPassword != "" {
			t.Fatalf("BackupPassword = %q, want empty in asymmetric mode", loaded.BackupPassword)
		}
	})

	t.Run("reads binary public key verbatim from BW_BACKUP_KEY_FILE", func(t *testing.T) {
		baseEnv(t)
		rawKey := []byte{0x99, 0x01, 0x0d, 0x04, 0x0a} // ends with 0x0a byte
		keyPath := filepath.Join(t.TempDir(), "backup.gpg")
		if err := os.WriteFile(keyPath, rawKey, 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		t.Setenv("BW_BACKUP_KEY_FILE", keyPath)

		loaded, err := Load([]string{"--encrypt=gpg"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !bytes.Equal([]byte(loaded.BackupKey), rawKey) {
			t.Fatalf("BackupKey bytes = %x, want %x", []byte(loaded.BackupKey), rawKey)
		}
	})

	t.Run("backup-key flag overrides env vars", func(t *testing.T) {
		baseEnv(t)
		emptyPath := filepath.Join(t.TempDir(), "env-key.asc")
		if err := os.WriteFile(emptyPath, []byte("env-file-key"), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		t.Setenv("BW_BACKUP_KEY", "env-key")
		t.Setenv("BW_BACKUP_KEY_FILE", emptyPath)

		loaded, err := Load([]string{"--encrypt=gpg", "--backup-key=flag-key"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.BackupKey != "flag-key" {
			t.Fatalf("BackupKey = %q, want %q", loaded.BackupKey, "flag-key")
		}
	})

	t.Run("backup-key-file flag overrides env vars", func(t *testing.T) {
		baseEnv(t)
		keyPath := filepath.Join(t.TempDir(), "flag-key.asc")
		if err := os.WriteFile(keyPath, []byte("flag-file-key"), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		t.Setenv("BW_BACKUP_KEY", "env-key")
		t.Setenv("BW_BACKUP_KEY_FILE", "/nonexistent/env-key.asc")

		loaded, err := Load([]string{"--encrypt=gpg", "--backup-key-file=" + keyPath}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.BackupKey != "flag-file-key" {
			t.Fatalf("BackupKey = %q, want %q", loaded.BackupKey, "flag-file-key")
		}
	})

	t.Run("rejects conflicting backup-key and backup-key-file flags", func(t *testing.T) {
		baseEnv(t)
		if _, err := Load([]string{"--encrypt=gpg", "--backup-key=abc", "--backup-key-file=/tmp/key.asc"}, io.Discard); !errors.Is(err, ErrBackupKeyConflict) {
			t.Fatalf("error = %v, want ErrBackupKeyConflict", err)
		}
	})

	t.Run("rejects empty explicit key flags and empty key file", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("BW_BACKUP_KEY", "env-key")

		if _, err := Load([]string{"--encrypt=gpg", "--backup-key="}, io.Discard); !errors.Is(err, ErrEmptyBackupKey) {
			t.Fatalf("--backup-key= error = %v, want ErrEmptyBackupKey", err)
		}
		if _, err := Load([]string{"--encrypt=gpg", "--backup-key-file="}, io.Discard); !errors.Is(err, ErrEmptyBackupKey) {
			t.Fatalf("--backup-key-file= error = %v, want ErrEmptyBackupKey", err)
		}

		emptyPath := filepath.Join(t.TempDir(), "empty.asc")
		if err := os.WriteFile(emptyPath, []byte("\n"), 0o600); err != nil {
			t.Fatalf("write empty file: %v", err)
		}
		if _, err := Load([]string{"--encrypt=gpg", "--backup-key-file=" + emptyPath}, io.Discard); !errors.Is(err, ErrEmptySecretFile) {
			t.Fatalf("empty --backup-key-file error = %v, want ErrEmptySecretFile", err)
		}

		t.Setenv("BW_BACKUP_KEY", "")
		t.Setenv("BW_BACKUP_KEY_FILE", emptyPath)
		if _, err := Load([]string{"--encrypt=gpg"}, io.Discard); !errors.Is(err, ErrEmptySecretFile) {
			t.Fatalf("empty BW_BACKUP_KEY_FILE error = %v, want ErrEmptySecretFile", err)
		}
	})

	t.Run("falls back to symmetric password prompt when no key is set", func(t *testing.T) {
		baseEnv(t)
		originalInteractive := isInteractive
		originalPrompt := promptForPassword
		t.Cleanup(func() {
			isInteractive = originalInteractive
			promptForPassword = originalPrompt
		})

		var prompts []string
		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer, prompt string) (string, error) {
			prompts = append(prompts, prompt)
			return "prompted-backup", nil
		}

		loaded, err := Load([]string{"--encrypt=gpg"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if loaded.BackupKey != "" || loaded.BackupPassword != "prompted-backup" {
			t.Fatalf("got BackupKey=%q BackupPassword=%q, want empty key and prompted password", loaded.BackupKey, loaded.BackupPassword)
		}
		if !slices.Equal(prompts, []string{"Backup Password: "}) {
			t.Fatalf("prompts = %v, want [Backup Password: ]", prompts)
		}
	})

	t.Run("falls back to symmetric backup password env and flag", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("BW_BACKUP_PASSWORD", "env-pw")
		loaded, err := Load([]string{"--encrypt=gpg"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() env error: %v", err)
		}
		if loaded.BackupPassword != "env-pw" {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, "env-pw")
		}

		loaded, err = Load([]string{"--encrypt=gpg", "--backup-password=flag-pw"}, io.Discard)
		if err != nil {
			t.Fatalf("Load() flag error: %v", err)
		}
		if loaded.BackupPassword != "flag-pw" {
			t.Fatalf("BackupPassword = %q, want %q", loaded.BackupPassword, "flag-pw")
		}
	})

	t.Run("fails in non-interactive mode when neither key nor password is set", func(t *testing.T) {
		baseEnv(t)
		originalInteractive := isInteractive
		t.Cleanup(func() { isInteractive = originalInteractive })
		isInteractive = func() bool { return false }

		if _, err := Load([]string{"--encrypt=gpg"}, io.Discard); err == nil {
			t.Fatal("expected error when neither backup key nor password is provided")
		}
	})

	t.Run("help documents gpg options", func(t *testing.T) {
		var buf bytes.Buffer
		_, err := Load([]string{"--help"}, &buf)
		if !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("Load(--help) error = %v, want flag.ErrHelp", err)
		}
		help := buf.String()
		for _, want := range []string{"--encrypt=gpg", "BW_BACKUP_KEY", "BW_BACKUP_KEY_FILE", "--backup-key=<key>", "--backup-key-file=<path>"} {
			if !strings.Contains(help, want) {
				t.Fatalf("help output missing %q:\n%s", want, help)
			}
		}
	})
}

func TestLoadRejectsVersionFlag(t *testing.T) {
	if _, err := Load([]string{"--version"}, io.Discard); err == nil {
		t.Fatal("expected error when --version flag is passed")
	}
}

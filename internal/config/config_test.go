package config

import (
	"io"
	"os"
	"path/filepath"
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

		promptCalled := false
		isInteractive = func() bool { return true }
		promptForPassword = func(_ io.Writer) (string, error) {
			promptCalled = true
			return "prompted-secret", nil
		}

		loaded, err := Load(nil, io.Discard)
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if !promptCalled {
			t.Fatal("expected interactive password prompt to be called")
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
		promptForPassword = func(_ io.Writer) (string, error) {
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
		promptForPassword = func(_ io.Writer) (string, error) {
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
		promptForPassword = func(_ io.Writer) (string, error) {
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

		if _, err := Load([]string{"--password-stdin"}, io.Discard); err == nil {
			t.Fatal("expected error for empty stdin password")
		}
	})
}

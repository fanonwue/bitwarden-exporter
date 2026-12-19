package bw

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type recordedCall struct {
	env  []string
	args []string
}

type fakeRunner struct {
	calls  []recordedCall
	stdout []byte
	err    error
}

func (f *fakeRunner) Run(_ context.Context, extraEnv []string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, recordedCall{
		env:  slices.Clone(extraEnv),
		args: slices.Clone(args),
	})
	return f.stdout, f.err
}

func TestClientCommands(t *testing.T) {
	ctx := context.Background()

	t.Run("ConfigureServer skips empty URL", func(t *testing.T) {
		runner := &fakeRunner{}
		client := NewClientWithRunner(runner)
		if err := client.ConfigureServer(ctx, "   "); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("expected 0 calls, got %d", len(runner.calls))
		}
	})

	t.Run("ConfigureServer sets server URL", func(t *testing.T) {
		runner := &fakeRunner{}
		client := NewClientWithRunner(runner)
		if err := client.ConfigureServer(ctx, "https://vault.bitwarden.eu"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantArgs := []string{"config", "server", "https://vault.bitwarden.eu"}
		if !slices.Equal(runner.calls[0].args, wantArgs) {
			t.Fatalf("args = %v, want %v", runner.calls[0].args, wantArgs)
		}
	})

	t.Run("LoginAPIKey passes credentials via env only", func(t *testing.T) {
		runner := &fakeRunner{}
		client := NewClientWithRunner(runner)
		if err := client.LoginAPIKey(ctx, "user.abc", "secret123"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantArgs := []string{"login", "--apikey"}
		wantEnv := []string{"BW_CLIENTID=user.abc", "BW_CLIENTSECRET=secret123"}
		if !slices.Equal(runner.calls[0].args, wantArgs) {
			t.Fatalf("args = %v, want %v", runner.calls[0].args, wantArgs)
		}
		if !slices.Equal(runner.calls[0].env, wantEnv) {
			t.Fatalf("env = %v, want %v", runner.calls[0].env, wantEnv)
		}
	})

	t.Run("Unlock trims session token and uses passwordenv", func(t *testing.T) {
		runner := &fakeRunner{stdout: []byte("session-token-xyz\n")}
		client := NewClientWithRunner(runner)
		session, err := client.Unlock(ctx, "my-master-pw")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if session != "session-token-xyz" {
			t.Fatalf("session = %q, want %q", session, "session-token-xyz")
		}
		wantArgs := []string{"unlock", "--passwordenv", "BW_PASSWORD", "--raw"}
		wantEnv := []string{"BW_PASSWORD=my-master-pw"}
		if !slices.Equal(runner.calls[0].args, wantArgs) {
			t.Fatalf("args = %v, want %v", runner.calls[0].args, wantArgs)
		}
		if !slices.Equal(runner.calls[0].env, wantEnv) {
			t.Fatalf("env = %v, want %v", runner.calls[0].env, wantEnv)
		}
	})

	t.Run("ExportZip passes session env and zip format", func(t *testing.T) {
		runner := &fakeRunner{}
		client := NewClientWithRunner(runner)
		if err := client.ExportZip(ctx, "sess", "/tmp/export.zip"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantArgs := []string{"export", "--format", "zip", "--output", "/tmp/export.zip"}
		wantEnv := []string{"BW_SESSION=sess"}
		if !slices.Equal(runner.calls[0].args, wantArgs) {
			t.Fatalf("args = %v, want %v", runner.calls[0].args, wantArgs)
		}
		if !slices.Equal(runner.calls[0].env, wantEnv) {
			t.Fatalf("env = %v, want %v", runner.calls[0].env, wantEnv)
		}
	})

	t.Run("Status parses unauthenticated JSON", func(t *testing.T) {
		runner := &fakeRunner{stdout: []byte(`{"serverUrl":null,"status":"unauthenticated"}`)}
		client := NewClientWithRunner(runner)
		status, err := client.Status(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !slices.Equal(runner.calls[0].args, []string{"status"}) {
			t.Fatalf("args = %v, want [status]", runner.calls[0].args)
		}
		if status.Status != "unauthenticated" || status.ServerURL != "" {
			t.Fatalf("status = %+v, want unauthenticated with empty ServerURL", status)
		}
		if status.IsLoggedIn() {
			t.Fatal("IsLoggedIn() = true, want false for unauthenticated")
		}
	})

	t.Run("Status parses locked and unlocked JSON", func(t *testing.T) {
		for _, state := range []string{"locked", "unlocked"} {
			runner := &fakeRunner{stdout: []byte(`{"serverUrl":"https://vault.bitwarden.eu","status":"` + state + `"}`)}
			client := NewClientWithRunner(runner)
			status, err := client.Status(ctx)
			if err != nil {
				t.Fatalf("Status(%s) error: %v", state, err)
			}
			if status.Status != state || status.ServerURL != "https://vault.bitwarden.eu" {
				t.Fatalf("status = %+v, want state=%q and eu server", status, state)
			}
			if !status.IsLoggedIn() {
				t.Fatalf("IsLoggedIn() = false, want true for %q", state)
			}
		}
	})

	t.Run("Status fails on invalid JSON or empty status", func(t *testing.T) {
		runner := &fakeRunner{stdout: []byte(`not-json`)}
		if _, err := NewClientWithRunner(runner).Status(ctx); err == nil {
			t.Fatal("expected error for invalid JSON")
		}

		runner = &fakeRunner{stdout: []byte(`{"serverUrl":null}`)}
		if _, err := NewClientWithRunner(runner).Status(ctx); !errors.Is(err, ErrEmptyStatus) {
			t.Fatalf("Status() error = %v, want %v", err, ErrEmptyStatus)
		}
	})
}

func TestExecRunnerAppDataDirEnv(t *testing.T) {
	hasAppDataDir := func(env []string) (string, bool) {
		for _, entry := range env {
			if value, ok := strings.CutPrefix(entry, "BITWARDENCLI_APPDATA_DIR="); ok {
				return value, true
			}
		}
		return "", false
	}

	t.Run("omits BITWARDENCLI_APPDATA_DIR when appDataDir is empty", func(t *testing.T) {
		t.Setenv("BITWARDENCLI_APPDATA_DIR", "/should/not/be/copied")
		runner := &execRunner{bwPath: "bw", appDataDir: ""}
		if value, found := hasAppDataDir(runner.buildEnv(nil)); found {
			t.Fatalf("unexpected BITWARDENCLI_APPDATA_DIR=%q in env", value)
		}
	})

	t.Run("sets BITWARDENCLI_APPDATA_DIR when appDataDir is provided", func(t *testing.T) {
		runner := &execRunner{bwPath: "bw", appDataDir: "/tmp/isolated-appdata"}
		value, found := hasAppDataDir(runner.buildEnv(nil))
		if !found || value != "/tmp/isolated-appdata" {
			t.Fatalf("BITWARDENCLI_APPDATA_DIR = (%q, %v), want (%q, true)", value, found, "/tmp/isolated-appdata")
		}
	})
}

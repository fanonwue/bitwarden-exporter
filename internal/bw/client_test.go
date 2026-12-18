package bw

import (
	"context"
	"slices"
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
}

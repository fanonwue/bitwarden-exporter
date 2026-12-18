package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteSubcommands(t *testing.T) {
	t.Run("no subcommand prints usage with commands section", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute(nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", stdout.String())
		}
		assertTopLevelUsage(t, stderr.String())
	})

	for _, helpArg := range []string{"help", "-h", "--help"} {
		t.Run(helpArg+" prints top-level usage", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute([]string{helpArg}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			assertTopLevelUsage(t, stderr.String())
		})
	}

	t.Run("version prints version to stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"version"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		got := strings.TrimSpace(stdout.String())
		if got != version() {
			t.Fatalf("stdout = %q, want %q", got, version())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr, got %q", stderr.String())
		}
	})

	t.Run("version --help prints version usage", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"version", "--help"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "Usage: bw-export version") {
			t.Fatalf("unexpected stderr:\n%s", stderr.String())
		}
	})

	t.Run("version rejects extra arguments", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"version", "extra"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", stdout.String())
		}
	})

	t.Run("version rejects unknown flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"version", "--unknown"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	})

	t.Run("run --help prints run usage", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"run", "--help"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		help := stderr.String()
		if !strings.Contains(help, "Usage: bw-export run") {
			t.Fatalf("run help missing run usage line:\n%s", help)
		}
		if strings.Contains(help, "-version") {
			t.Fatalf("run help should not mention -version:\n%s", help)
		}
	})

	for _, badCmd := range []string{"--version", "unknown"} {
		t.Run("rejects "+badCmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute([]string{badCmd}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1", code)
			}
			if !strings.Contains(stderr.String(), "unknown subcommand") {
				t.Fatalf("stderr missing unknown subcommand error:\n%s", stderr.String())
			}
			assertTopLevelUsage(t, stderr.String())
		})
	}
}

func assertTopLevelUsage(t *testing.T, output string) {
	t.Helper()
	for _, want := range []string{
		"Usage: bw-export <command>",
		"Commands:",
		"run",
		"version",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("usage output missing %q:\n%s", want, output)
		}
	}
}

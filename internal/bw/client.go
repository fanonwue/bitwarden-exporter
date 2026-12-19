// Package bw wraps the official Bitwarden CLI (`bw`) for unattended vault exports.
package bw

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Sentinel errors returned when the `bw` CLI produces unexpected empty output.
var (
	ErrEmptyStatus     = errors.New("bw status returned an empty status field")
	ErrEmptySessionKey = errors.New("bw unlock returned an empty session key")
)

// Runner executes a single `bw` command. Abstracted as an interface so unit
// tests can verify CLI invocations without requiring a live `bw` binary.
type Runner interface {
	Run(ctx context.Context, extraEnv []string, args ...string) (stdout []byte, err error)
}

// Client orchestrates Bitwarden CLI commands. When an appDataDir is provided,
// commands run inside that isolated directory so automated runs never interfere
// with a user's own `bw` session.
type Client struct {
	runner Runner
}

// NewClient constructs a Client backed by the real `bw` binary at bwPath.
// When appDataDir is non-empty, it is passed via BITWARDENCLI_APPDATA_DIR to
// isolate CLI state.
func NewClient(bwPath, appDataDir string) *Client {
	return &Client{
		runner: &execRunner{
			bwPath:     bwPath,
			appDataDir: appDataDir,
		},
	}
}

// NewClientWithRunner constructs a Client using a custom Runner (for tests).
func NewClientWithRunner(runner Runner) *Client {
	return &Client{runner: runner}
}

// Status represents the JSON output returned by `bw status`.
type Status struct {
	ServerURL string `json:"serverUrl"`
	Status    string `json:"status"`
}

// IsLoggedIn reports whether the bw CLI already has an authenticated session
// (status is "locked" or "unlocked").
func (s Status) IsLoggedIn() bool {
	return s.Status == "locked" || s.Status == "unlocked"
}

// Status queries `bw status` and returns the parsed client status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	output, err := c.runner.Run(ctx, nil, "status")
	if err != nil {
		return Status{}, fmt.Errorf("bw status: %w", err)
	}

	var status Status
	if err := json.Unmarshal(output, &status); err != nil {
		return Status{}, fmt.Errorf("parse bw status output: %w", err)
	}
	if status.Status == "" {
		return Status{}, ErrEmptyStatus
	}
	return status, nil
}

// ConfigureServer sets the target Bitwarden server URL (for example
// "https://vault.bitwarden.eu"). Must be called before LoginAPIKey.
// If serverURL is empty, this is a no-op and bw keeps its default server.
func (c *Client) ConfigureServer(ctx context.Context, serverURL string) error {
	if strings.TrimSpace(serverURL) == "" {
		return nil
	}
	if _, err := c.runner.Run(ctx, nil, "config", "server", serverURL); err != nil {
		return fmt.Errorf("bw config server: %w", err)
	}
	return nil
}

// LoginAPIKey authenticates with Bitwarden using a Personal API Key.
// Credentials are passed exclusively via subprocess environment variables.
func (c *Client) LoginAPIKey(ctx context.Context, clientID, clientSecret string) error {
	env := []string{
		"BW_CLIENTID=" + clientID,
		"BW_CLIENTSECRET=" + clientSecret,
	}
	if _, err := c.runner.Run(ctx, env, "login", "--apikey"); err != nil {
		return fmt.Errorf("bw login --apikey: %w", err)
	}
	return nil
}

// Unlock decrypts the local vault using the master password and returns the
// raw BW_SESSION key required by subsequent commands.
func (c *Client) Unlock(ctx context.Context, password string) (string, error) {
	// Pass the master password via an environment variable scoped strictly to
	// this subprocess; --passwordenv instructs bw to read it from there.
	env := []string{"BW_PASSWORD=" + password}
	output, err := c.runner.Run(ctx, env, "unlock", "--passwordenv", "BW_PASSWORD", "--raw")
	if err != nil {
		return "", fmt.Errorf("bw unlock: %w", err)
	}

	session := strings.TrimSpace(string(output))
	if session == "" {
		return "", ErrEmptySessionKey
	}
	return session, nil
}

// Sync refreshes the local vault cache from the Bitwarden server.
func (c *Client) Sync(ctx context.Context, session string) error {
	env := []string{"BW_SESSION=" + session}
	if _, err := c.runner.Run(ctx, env, "sync"); err != nil {
		return fmt.Errorf("bw sync: %w", err)
	}
	return nil
}

// ExportZip exports the individual vault (JSON + attachments) as an unencrypted
// ZIP file at outputPath.
func (c *Client) ExportZip(ctx context.Context, session, outputPath string) error {
	env := []string{"BW_SESSION=" + session}
	if _, err := c.runner.Run(ctx, env, "export", "--format", "zip", "--output", outputPath); err != nil {
		return fmt.Errorf("bw export --format zip: %w", err)
	}
	return nil
}

// Logout terminates the authenticated bw CLI session.
func (c *Client) Logout(ctx context.Context) error {
	if _, err := c.runner.Run(ctx, nil, "logout"); err != nil {
		return fmt.Errorf("bw logout: %w", err)
	}
	return nil
}

// execRunner runs the real `bw` executable via os/exec.
type execRunner struct {
	bwPath     string
	appDataDir string
}

// inheritedEnvKeys lists host environment variables safe and useful to forward
// to the bw subprocess (binary lookup, TLS trust store, HTTP proxies).
var inheritedEnvKeys = []string{
	"PATH",
	"HOME",
	"TMPDIR",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
	"NODE_EXTRA_CA_CERTS",
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"NO_PROXY",
	"http_proxy",
	"https_proxy",
	"no_proxy",
}

func (r *execRunner) Run(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
	// Always pass --nointeraction so unattended runs fail fast instead of
	// blocking indefinitely on an interactive prompt.
	fullArgs := append([]string{"--nointeraction"}, args...)
	command := exec.CommandContext(ctx, r.bwPath, fullArgs...)

	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	command.Env = r.buildEnv(extraEnv)

	if err := command.Run(); err != nil {
		errorMessage := strings.TrimSpace(stderr.String())
		if errorMessage == "" {
			errorMessage = strings.TrimSpace(stdout.String())
		}
		if errorMessage != "" {
			return nil, fmt.Errorf("%w: %s", err, errorMessage)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func (r *execRunner) buildEnv(extraEnv []string) []string {
	env := make([]string, 0, len(inheritedEnvKeys)+len(extraEnv)+1)
	for _, key := range inheritedEnvKeys {
		if value, found := os.LookupEnv(key); found {
			env = append(env, key+"="+value)
		}
	}
	if r.appDataDir != "" {
		env = append(env, "BITWARDENCLI_APPDATA_DIR="+r.appDataDir)
	}
	env = append(env, extraEnv...)
	return env
}

# bitwarden-exporter (`bw-export`)

A small Go CLI wrapper around the official Bitwarden CLI (`bw`) for automated and unattended backups of an individual Bitwarden vault (including attachments) as a ZIP archive, with optional AES-256 header-encrypted 7-Zip encryption.

## Features

- Exports the individual vault as a timestamped ZIP archive (`bitwarden-backup-YYYYMMDD-HHMMSSZ.zip`, or `.zip.7z` when encrypted).
- Optional 7-Zip encryption (`--encrypt=7z`) using AES-256 with encrypted archive headers (`-mhe=on`) and store-only mode (`-mx=0`, avoiding re-compression).
- Keeps unencrypted staging files in RAM-backed `/dev/shm` when available and writable, and best-effort zeroes and deletes them on exit.
- Atomic backup output via a temporary file in the destination directory and rename, with restrictive permissions (`0600` files, `0700` output directory).
- Multiple ways to handle secrets: environment variables, Docker-style `*_FILE` secrets, `--password-stdin`, and hidden TTY prompts.
- Runs `bw` with `--nointeraction` and forwards only a minimal set of environment variables plus per-command credentials.
- Graceful `SIGINT`/`SIGTERM` handling so workspace cleanup (and logout, when enabled) still runs.
- Optional isolated `bw` state via `--rm` (`BITWARDENCLI_APPDATA_DIR`).
- Includes a minimal glibc-based Docker image bundling the standalone `bw` CLI and `7z`.

## Requirements

### Running locally

- [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`) available in `PATH` or configured via `--bw-path` / `BW_PATH`.
- `7z` (from `p7zip` / `7zip`) if using `--encrypt=7z`.
- Go **1.27+** to build from source.
- A Bitwarden **Personal API Key** (`client_id` and `client_secret`) and the vault master password.

### Running in Docker

- Docker (the image bundles `bw` and `7zip` on `debian:trixie-slim`).

## Build & Install

```sh
# Download and verify Go dependencies
make deps

# Build development binary to ./bin/bw-export
make build

# Build stripped production binary to ./bin/bw-export
TARGET=prod make build

# Build and install to ~/.local/bin/bw-export
TARGET=prod make install
```

Optional `Makefile` variables:

- `TARGET=prod` (or `production`) — builds with `-tags release`, `-ldflags "-w -s"`, and `-trimpath`.
- `GOAMD64` — amd64 microarchitecture level (default: `v2`).
- `BUILD_DATE` — timestamp embedded into `bw-export version` (default: current local timestamp).
- `GOOS=windows` — outputs `bin/bw-export.exe`. Note that Windows builds are barely tested at this time.

Run the tests with:

```sh
go test ./...
```

## Usage

```text
bw-export <command> [--flag=value ...]

Commands:
  run      Export the Bitwarden vault
  version  Print version information and exit
```

Use `bw-export <command> --help` for command-specific help.

### Quick Start (Interactive)

When `BW_CLIENTID` and `BW_CLIENTSECRET` are set and stdin is a terminal, `bw-export` prompts for the vault master password (and the backup password when `--encrypt=7z` is enabled) with echo disabled:

```sh
export BW_CLIENTID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export BW_CLIENTSECRET="your-api-key-secret"

bw-export run --encrypt=7z --output-dir=./backups
```

### Unattended Run (Secret Files)

For cron jobs, scripts, or containers, supply credentials using `*_FILE` paths (trailing CR/LF characters are stripped while preserving leading/trailing spaces):

```sh
BW_CLIENTID_FILE=/path/to/bw_client_id \
BW_CLIENTSECRET_FILE=/path/to/bw_client_secret \
BW_PASSWORD_FILE=/path/to/bw_password \
BW_BACKUP_PASSWORD_FILE=/path/to/bw_backup_password \
bw-export run --encrypt=7z --output-dir=/backups --rm
```

### Reading the Master Password from stdin

```sh
printf '%s\n' "$VAULT_PASSWORD" | bw-export run --password-stdin --output-dir=./backups
```

### Self-hosted / EU Cloud

```sh
bw-export run --server=https://vault.bitwarden.eu --output-dir=./backups
```

If `bw` is already logged in to a different server, `bw-export` fails with an error instructing you to log out first or use `--rm`.

## Configuration Reference

### Flags (`bw-export run`)

Flags override their corresponding environment variables.

| Flag | Env var | Default | Description |
| --- | --- | --- | --- |
| `--server` | `BW_SERVER` | *(empty; `bw` default: `https://vault.bitwarden.com`)* | Bitwarden server URL (e.g. `https://vault.bitwarden.eu`). |
| `--output-dir` | `OUTPUT_DIR` | `./backups` *(Docker: `/backups`)* | Directory where timestamped backup files are written. |
| `--bw-path` | `BW_PATH` | `bw` | Path or executable name of the Bitwarden CLI binary. |
| `--work-dir` | `WORK_DIR` | *(auto: `/dev/shm` if writable, else OS temp dir)* | Parent directory for temporary unencrypted staging files. |
| `--encrypt` | `BW_ENCRYPT` | *(none)* | Encryption mode. Supported value: `7z`. |
| `--backup-password` | `BW_BACKUP_PASSWORD` / `BW_BACKUP_PASSWORD_FILE` | *(none)* | Password for `--encrypt=7z`. **Discouraged**: exposes the password in process lists and shell history. |
| `--password-stdin` | — | `false` | Read one line for the Bitwarden master password from stdin. |
| `--rm` | — | `false` | Isolate `bw` CLI state in a temporary `BITWARDENCLI_APPDATA_DIR` and remove it on exit. |
| `--save-login` | — | `true` (`false` with `--rm`) | Keep the `bw` CLI login session after exit instead of running `bw logout`. |

> **Note:** `--save-login` defaults to `true`, and is automatically set to `false` when `--rm` is passed. Explicitly combining `--rm` with `--save-login=true` (or `--save-login`) returns an error.

### Secrets

All three Bitwarden credentials are required on every run (even if `bw` already has an existing session).

| Secret | Env var | File env var | Notes |
| --- | --- | --- | --- |
| API Client ID | `BW_CLIENTID` | `BW_CLIENTID_FILE` | Personal API Key client ID. |
| API Client Secret | `BW_CLIENTSECRET` | `BW_CLIENTSECRET_FILE` | Personal API Key client secret. |
| Vault Password | `BW_PASSWORD` | `BW_PASSWORD_FILE` | Also accepted via `--password-stdin` or interactive TTY prompt. |
| Backup Password | `BW_BACKUP_PASSWORD` | `BW_BACKUP_PASSWORD_FILE` | Required when `--encrypt=7z` / `BW_ENCRYPT=7z`. Also accepted via `--backup-password` or interactive TTY prompt. Must not contain newline characters. |

Precedence rules:

- If a `*_FILE` variable is set (non-empty), it is read instead of the corresponding plain env var (an empty or unreadable file returns an error).
- If `--password-stdin` is set, `BW_PASSWORD` and `BW_PASSWORD_FILE` are ignored.
- If `--backup-password` is explicitly passed on the CLI, `BW_BACKUP_PASSWORD`, `BW_BACKUP_PASSWORD_FILE`, and interactive prompting are skipped.

## How a Run Works

1. Creates a private (`0700`) temporary workspace (preferring `/dev/shm`, falling back to the OS temp dir unless `--work-dir` is set).
2. Checks `bw status`.
   - If not logged in: optionally runs `bw config server <url>`, then `bw login --apikey`.
   - If already logged in: skips login and verifies the active server matches `--server` (if specified).
3. Unlocks the vault (`bw unlock --passwordenv BW_PASSWORD --raw`) and syncs it (`bw sync`).
4. Exports the individual vault as an unencrypted ZIP (`bw export --format zip`) into the staging workspace.
5. Writes the output to a hidden temp file in `OUTPUT_DIR`:
   - Plaintext mode: copies directly with mode `0600` (`bitwarden-backup-YYYYMMDD-HHMMSSZ.zip`).
   - `7z` mode: invokes `7z a -t7z -mhe=on -mx=0 -p -y` (passing the password over stdin), sets mode `0600`, fsyncs, and moves into place (`bitwarden-backup-YYYYMMDD-HHMMSSZ.zip.7z`).
6. Atomically renames the temp file to its final name.
7. If the exporter initiated login and `--save-login=false`, runs `bw logout` (with a 10-second timeout).
8. Best-effort zeroes regular files in the staging workspace and deletes it.

## Restoring / Decrypting a Backup

If encrypted with `--encrypt=7z`:

```sh
7z x bitwarden-backup-20260101-120000Z.zip.7z
unzip bitwarden-backup-20260101-120000Z.zip -d restored-vault
```

## Docker

### Build the Image

```sh
docker build -t bitwarden-exporter .
```

The Dockerfile uses `debian:trixie-slim` because the standalone Bitwarden CLI Linux binary links against glibc. To pin a specific CLI release or target another architecture (such as arm64), override `BW_DOWNLOAD_URL`:

```sh
docker build \
  --build-arg BW_DOWNLOAD_URL="https://github.com/bitwarden/clients/releases/download/cli-vX.Y.Z/bw-linux-X.Y.Z.zip" \
  -t bitwarden-exporter .
```

### Run with Mounted Secret Files

```sh
docker run --rm \
  -e UID="$(id -u)" \
  -e GID="$(id -g)" \
  -e BW_ENCRYPT=7z \
  -e BW_CLIENTID_FILE=/run/secrets/bw_client_id \
  -e BW_CLIENTSECRET_FILE=/run/secrets/bw_client_secret \
  -e BW_PASSWORD_FILE=/run/secrets/bw_password \
  -e BW_BACKUP_PASSWORD_FILE=/run/secrets/bw_backup_password \
  -v "$(pwd)/secret:/run/secrets:ro" \
  -v "$(pwd)/backups:/backups" \
  bitwarden-exporter run --rm
```

### Container Details

- **Privilege drop:** The entrypoint starts as `root` only to ensure `HOME` and `OUTPUT_DIR` are writable and then executes `bw-export` via `setpriv` as `UID:GID` (default `10001:10001`), so `bw-export` runs as PID 1 and receives signals directly.
- **Custom `--user`:** If started as a non-root user (e.g. `docker run --user 1000:1000`), the entrypoint skips `setpriv` and runs `bw-export` directly.
- **Default output path:** `OUTPUT_DIR` defaults to `/backups` (declared as a `VOLUME`).

## Security Notes

- The `bw` subprocess receives only a curated allowlist of environment variables (`PATH`, `HOME`, `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and lowercase proxy variants), plus `BITWARDENCLI_APPDATA_DIR` (when `--rm` is enabled) and credentials strictly for the specific command that requires them.
- For `7z` encryption, the password is sent via stdin (`-p`) and never passed on the `7z` command line.
- Logs are emitted as structured text to `stderr` (`slog`).
- Keep `secret/` and `backups/` out of version control (both are already listed in `.gitignore`).

### AI Disclosure:

This README has been partly written by AI. Parts of the code have been generated using AI tooling as well, but it's 100% human reviewed.
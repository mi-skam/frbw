# frbw

`frbw` is a maintenance fork of [rbw](https://github.com/doy/rbw), an
unofficial command-line client for Bitwarden-compatible vaults. It keeps
rbw's commands and background agent, with a focus on **Vaultwarden**
compatibility, reliable sync and safe edits. See the [release notes](CHANGELOG.md)
and [upstream triage and maintenance plan](docs/UPSTREAM.md).

## Installation

Install `pinentry` and use current stable Rust. To build both executables:

```sh
cargo install --locked --git https://github.com/mi-skam/frbw --tag 1.15.1
```

Or run `cargo install --locked --path .` in a checkout. For prebuilt binaries
see [releases](https://github.com/mi-skam/frbw/releases). Keep `frbw` and
`frbw-agent` together on `PATH`. Packages for `rbw` do not install this fork.

### Nix

Run `nix run github:mi-skam/frbw -- --help` or build a local checkout with
`nix build`. The package includes `frbw`, `frbw-agent`, and shell
completions. It uses the default Cargo features (clipboard support, no
SSH signing) and provides a terminal pinentry fallback.

To use frbw from another flake, add this input:

```nix
inputs.frbw.url = "github:mi-skam/frbw";
```

Include `frbw` in your `outputs` arguments, then add
`frbw.packages.${system}.default` to your package list, where `system` is
your target platform (for example, `"x86_64-linux"` or `"aarch64-darwin"`).
The package is also available as `frbw.packages.${system}.frbw`. If you
prefer to build with your own Nixpkgs, add `frbw.overlays.default` to your
overlays and use `pkgs.frbw`.

## Start with Vaultwarden

```sh
frbw config set base_url https://vault.example.org
frbw config set email you@example.org
frbw login
frbw sync
frbw ls
```

Use your server root, not its `/api` path. Set `frbw config set pinentry
/path/to/pinentry` if needed. The fork uses separate configuration, device ID,
cache and agent sockets. Log in afresh; do not copy `rbw`'s token cache.
`RBW_PROFILE` does not select a `frbw` vault. To switch back, run
`frbw stop-agent` and use `rbw` as before.

**Compatibility:** tested with Vaultwarden 1.37.5. Hosted Bitwarden accounts
using the new single encrypted `data` payload with a null `name` are not
supported yet ([upstream #401](https://github.com/doy/rbw/issues/401)).

## Configuration

Configuration options are set using the `frbw config` command. Available
configuration options:

* `email`: The email address to use as the account name when logging into the
  Bitwarden server. Required.
* `sso_id`: The SSO organization ID. Defaults to regular login process if unset.
* `base_url`: The URL of the Bitwarden server to use. Defaults to the official
  server at `https://api.bitwarden.com/` if unset.
* `identity_url`: The URL of the Bitwarden identity server to use. If unset,
  will use the `/identity` path on the configured `base_url`, or
  `https://identity.bitwarden.com/` if no `base_url` is set.
* `ui_url`: The URL of the Bitwarden UI to use. If unset,
  will default to `https://vault.bitwarden.com/`.
* `notifications_url`: The URL of the Bitwarden notifications server to use.
  If unset, will use the `/notifications` path on the configured `base_url`,
  or `https://notifications.bitwarden.com/` if no `base_url` is set.
* `lock_timeout`: The number of seconds to keep the master keys in memory for
  before requiring the password to be entered again. Defaults to `3600` (one
  hour).
* `sync_interval`: `frbw` will automatically sync the database from the server
  at an interval of this many seconds, while the agent is running. Setting
  this value to `0` disables this behavior. Defaults to `3600` (one hour).
* `pinentry`: The
  [pinentry](https://www.gnupg.org/related_software/pinentry/index.html)
  executable to use. Defaults to `pinentry`.
* `client_cert_path`: Path to a PEM-encoded client certificate file to use for
  mutual TLS (mTLS) authentication with the Bitwarden server. If unset, no
  client certificate is used.

### Profiles

`frbw` supports different configuration profiles, which can be switched
between by using the `FRBW_PROFILE` environment variable. Setting it to a name
(for example, `FRBW_PROFILE=work` or `FRBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.

## Usage

`frbw edit` opens an editor on a terminal. Redirected input **replaces** the
password and notes (password on the first line, notes below). Empty or
whitespace-only redirected input is rejected. Back up important items before
trying a new client.

Commands can generally be used directly, and will handle logging in or
unlocking as necessary. For instance, running `frbw ls` will run `frbw unlock` to
unlock the password database before generating the list of entries (but will
not attempt to log in to the server), `frbw sync` will automatically run `frbw
login` to log in to the server before downloading the password database (but
will not unlock the database), and `frbw add` will do both.

Logging into the server and unlocking the database will only be done as
necessary, so running `frbw login` when you are already logged in will do
nothing, and similarly for `frbw unlock`. If necessary, you can explicitly log
out by running `frbw purge`, and you can explicitly lock the database by running
`frbw lock` or `frbw stop-agent`.

`frbw help` can be used to get more information about the available
functionality.

Run `frbw get <name>` to get your passwords. If you also want to get the username
or the note associated, you can use the flag `--full`. You can also use the flag
`--field={field}` to get whatever default or custom field you want. The `--raw`
flag will show the output as JSON. In addition to matching against the name,
you can pass a UUID as the name to search for the entry with that id, or a
URL to search for an entry with a matching website entry.

*Note to users of the official Bitwarden server (at bitwarden.com)*: The
official server has a tendency to detect command line traffic as bot traffic
(see [this issue](https://github.com/bitwarden/cli/issues/383) for details). In
order to use `frbw` with the official Bitwarden server, you will need to first
run `frbw register` to register each device using `frbw` with the Bitwarden
server. This will prompt you for your personal API key which you can find using
the instructions [here](https://bitwarden.com/help/article/personal-api-key/).

### SSH Agent

SSH signing is opt-in. Build with `cargo install --locked --path . --features ssh-agent`
using stable Rust. The optional dependencies are subject to
[RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) and
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620).
The default build excludes them and can still retrieve SSH key entries.

With that feature, `frbw-agent` includes an SSH agent for signing SSH authentication
challenges directly. To use it, ensure that frbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
frbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/frbw/ssh-agent-socket"
```

If you're using a profile, the socket will be located at
`"$XDG_RUNTIME_DIR/frbw-<profile>/ssh-agent-socket"`.

### 2FA support

`frbw` supports the following 2FA mechanisms :

* Email
* Authenticator App
* Yubico OTP security key (https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)

WebAuthn / Passkey and Duo security are unsupported 2FA mechanisms.

If you use only unsupported 2FA mechanism, you need to add a supported 2FA
mechanism on your bitwarden account to use frbw. It allows you to use frbw
with a supported mechanism, and use other clients with you preferred
2FA mechanism.

## Development checks

```sh
cargo fmt --check
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -Dwarnings
cargo deny check  # default dependency graph
cargo build --locked --release
FRBW_TEST_BIN=target/release python3 tools/vaultwarden-test.py
```

The last step needs Docker and Python's `cryptography` package. It runs a
loopback-only Vaultwarden container with disposable storage, a temporary
profile, and generated keys. It does not need your email, password or token.

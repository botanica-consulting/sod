# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.3.0 (unreleased)

- SSH identities use Secure Enclave ML-DSA-65 exclusively. Requires macOS 26 or later
  and client/server support for `ssh-mldsa-65`, tested with PKIX-SSH 20.1.
- New handle format, default key `~/.ssh/id_sod_mldsa65` and socket
  `~/.ssh/sod-mldsa65-agent.sock`. Generate and authorize a new identity before
  retiring a 0.2 key. Previous handles cannot be converted.
- Git signing setup checks for compatible SSHSIG tooling. See the README for
  forwarding limits and the attended Secure Enclave test suite.

## [Unreleased]

### Added
- Single `sd` binary with `ssh-keygen` / `ssh-agent` / `ssh-add` subcommands
  (built on swift-argument-parser), replacing the separate `se-ssh-*` executables.
- `sd ssh-keygen -y` to reprint a public-key line from a handle; faithful
  `ssh-keygen`-style output with a SHA256 fingerprint.
- `sd ssh-agent`: persistent + reuse model on a fixed `~/.ssh/sod-agent.sock`;
  serves the default `~/.ssh/id_sod` automatically (drop it with `sd ssh-add -d`/`-D`);
  `-d` foreground mode, `-k` to kill, and faithful `-s`/`-c` shell dialects.
- `sd install` / `sd uninstall`: one-step login setup — installs a per-user
  LaunchAgent, offers to create `~/.ssh/id_sod` if missing, and prints an
  `echo … >> <rcfile>` command plus `exec $SHELL` to point your shell at the agent
  (detects zsh/bash/fish/csh).
- `sd ssh-add`: loads `~/.ssh/id_sod` by default; `-D` removes all keys.
- `sd doctor`: a read-only health check of your setup — Secure Enclave availability,
  the default key, the login agent (installed + loaded), the live socket and the key
  loaded in it, and whether `SSH_AUTH_SOCK` is set in the current shell and exported
  from its startup file — with actionable hints and a non-zero exit when unhealthy.
  Also checks that `git`/`gh` are installed and, inside a repo, that its SSH-signing
  config is coherent.
- `sd setup-git-signing`: configure the current repo to sign git tags/commits with your
  Secure-Enclave key over SSH — sets `gpg.format=ssh`, `user.signingkey`, and
  `gpg.ssh.allowedSignersFile`, and appends your key to `allowed_signers`. Prints a plan and
  asks first, is idempotent, and refuses to overwrite an existing (e.g. GPG) config without
  `--force`. By default it turns on both `commit.gpgsign` and `tag.gpgsign` (every commit and
  annotated tag auto-signed, one Touch ID each); opt out with `--no-auto-sign-commits` /
  `--no-auto-sign-tags`, which also turn a bit back off if the repo already has it on. For
  GitHub's Verified badge, when you have no `user.email` it asks for your GitHub username and
  sets a repo-local `user.email` of `<user>@users.noreply.github.com` (i.e. `--github-user
  alice` → `alice@users.noreply.github.com`); under `-y`, pass `--github-user` or `--email`.
  An existing `user.email` is left untouched.
- Packaging: universal (arm64+x86_64) binary, notarizable `.pkg` (signing opt-in),
  Homebrew tap formula, tag-driven GitHub Release workflow, and a man page.
- CI (GitHub Actions): lint, build matrix, mock unit + end-to-end tests, coverage.

### Changed
- Renamed the project from `se-ssh` to **`sod`** (Botanica Software Labs).
- The invocable command is **`sd`** (in the spirit of `fd`/`rg`). The product name,
  repository, default key (`~/.ssh/id_sod`), agent socket, bundle identifiers, and
  handle-file magic all remain `sod`.
- Default key is now `~/.ssh/id_sod`; default socket `~/.ssh/sod-agent.sock`.
- New handle-file magic `SOD-HANDLE-v1`; the legacy `SE-SSH-HANDLE-v1` is still
  accepted on read, so existing keys keep working.

[Unreleased]: https://github.com/botanica-consulting/sod/commits/main

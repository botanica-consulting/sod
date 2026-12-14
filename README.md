<div align="center">

<a href="https://botanica.consulting"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/botanica-software-labs-light.png"><img src="docs/assets/botanica-software-labs.png" width="180" alt="Botanica Software Labs"></picture></a>

<img src="docs/assets/sod-logo.png" width="150" alt="sod logo — a patch of grass on a soil block"/>

# sod

**SSH native keys, sealed in the Secure Enclave. Use Touch ID to login.**

[![CI](https://github.com/botanica-consulting/sod/actions/workflows/ci.yml/badge.svg)](https://github.com/botanica-consulting/sod/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![macOS 26+](https://img.shields.io/badge/macOS-26%2B-black?logo=apple)](#requirements)
[![Swift 6](https://img.shields.io/badge/Swift-6-orange?logo=swift)](Package.swift) <img src="docs/assets/touchid-fp.png" height="20" alt="Touch ID">

</div>

**sod 0.3** serves one SSH identity type, `ssh-mldsa-65`. Apple's Secure Enclave
generates the private key and signs behind a fresh user-presence check. The SSH
client and server must both understand this algorithm. PKIX-SSH 20.1 is the tested peer.

| Command | Like | Does |
|---|---|---|
| `sd ssh-keygen` | `ssh-keygen` | create a Secure-Enclave ML-DSA-65 key (an opaque handle + a standard `.pub`) |
| `sd ssh-agent` | `ssh-agent` | run the agent on a unix socket; print `SSH_AUTH_SOCK` to use it |
| `sd ssh-add` | `ssh-add` | load / unload / list keys in the agent — no PIN prompt |
| `sd ssh-copy-id` | `ssh-copy-id` | authorize your key on a server — defaults `-i ~/.ssh/id_sod_mldsa65.pub` |

Plus **`sd install`** — the one-step login setup: it runs the agent at every login and
prints the single line to add to your shell startup file (`sd uninstall` reverses it).

And **`sd doctor`** — a read-only health check of your whole setup (SSH client, Secure Enclave, the
default key, the login agent, the live socket, and your shell wiring) that tells you
exactly what to fix.

And **`sd setup-git-signing`** — configures the current repo to sign git commits and tags with
your sod key when Git has a compatible SSHSIG signer (Touch ID per signature). By default it auto-signs both (opt out with
`--no-auto-sign-commits` / `--no-auto-sign-tags`). It prints a plan and asks before changing
anything, and won't overwrite an existing GPG setup without `--force`.

## Why sod
- **Minimal.** CLI-only, idiomatic, minimal surface interoping Secure Enclave to OpenSSH utilities.
  Barebones, no-fluff. 
- **Presence on every signature.** Touch ID with
  passcode fallback, durable across fingerprint re-enrollment.
- **Non-exportable.** The handle file is an opaque, device-bound blob with no usable
  secret. Only this Mac's Secure Enclave can use the key, and only through the agent.
- **SSH agent protocol.** Compatible clients request signatures over a local Unix socket.
- **Zero conf.** Runs as an independent ssh agent, does not meddle with your other SSH key flows.
- **Lean.** A single notarized or self-built binary, dependant **purely** on Apple code - _zero third-party dependencies_.

## Requirements

- macOS 26 or later on a Mac with an ML-DSA-capable Secure Enclave.
- A client and server supporting the exact `ssh-mldsa-65` algorithm. Before creating a key,
  run `sd doctor --ssh`. It shows which `ssh` your PATH selects and checks its `ssh -Q key`
  output. If the check fails, put a compatible client such as [PKIX-SSH 20.1](https://roumenpetrov.info/secsh/)
  first on PATH. On the server, confirm that `ssh-mldsa-65` is enabled for user authentication.
  OpenSSH's ML-DSA-44/Ed25519 hybrid uses a different key format.
- To build, use the macOS 26 SDK or later and Swift 6. The Command Line Tools suffice.

### Upgrading from 0.2

0.3 uses a new default handle (`~/.ssh/id_sod_mldsa65`) and agent socket
(`~/.ssh/sod-mldsa65-agent.sock`). Run `sd install`, update your shell or per-host
`IdentityAgent` setting, and authorize the new `.pub` on each compatible server.
Keep access through your existing key until you have tested a fresh login. Then remove the
old P-256 public key from each server's authorized keys to retire that credential.
Legacy handles stay on disk and 0.3 rejects them.

## Install

Two ways to get the `sd` binary — pick whichever suits you. **Either way, the one-time
setup afterward is the same: `sd install` (see [Quickstart](#quickstart)).**

### Homebrew

```sh
brew install botanica-consulting/tap/sod
```

Builds from source, so it needs a Swift toolchain — the Xcode **Command Line Tools**
(`xcode-select --install`), *not* the full Xcode app.

### Prebuilt installer — no toolchain

Download `sod-<version>.pkg` from [Releases](https://github.com/botanica-consulting/sod/releases)
and open it. It's a **notarized, universal binary**: no Homebrew, no compiler, nothing to
build. It copies `sd` to `/usr/local/bin` (plus its man page and shell completions) and
**nothing else** — it does not touch your shell startup files or any agent. You still run
`sd install` once afterward.

### From source

```sh
git clone https://github.com/botanica-consulting/sod && cd sod
make install      # builds a universal binary, installs to /usr/local (sudo)
# or just: swift build -c release   (binary at .build/release/sd)
```

### Shell completions

Homebrew and the `.pkg` install zsh / bash / fish completions automatically, and so does
`make install`. After a bare `swift build`, generate them yourself:

```sh
sd --generate-completion-script zsh  > /usr/local/share/zsh/site-functions/_sd
sd --generate-completion-script bash > /usr/local/etc/bash_completion.d/sd
sd --generate-completion-script fish > /usr/local/share/fish/vendor_completions.d/sd.fish
```

## Quickstart

These steps are the same no matter how you installed `sd` — Homebrew and the `.pkg` both
land you here, and **`sd install` is the shared setup step.**

```sh
sd doctor --ssh        # check the SSH client before creating a key
sd install             # offers to create ~/.ssh/id_sod_mldsa65, runs the login agent, prints your shell line
sd doctor              # verify it's all wired up (key, agent, login item, shell)
```

`sd install` does the whole setup: it offers to create `~/.ssh/id_sod_mldsa65` if you don't have one,
then installs a per-user LaunchAgent that runs at every login on the fixed socket
`~/.ssh/sod-mldsa65-agent.sock`. The agent **serves `~/.ssh/id_sod_mldsa65` automatically** — no `sd ssh-add`
needed; it shows up in `sd ssh-add -L` and you can drop it with `sd ssh-add -d`/`-D`. Finally,
`sd install` **prints** an `echo … >> <rcfile>` command plus `exec $SHELL` to point your shell
at the agent — it never edits your startup file for you; you run the printed `echo`. After that,
`ssh` uses sod with Touch ID on every connection. (`sd uninstall` reverses it.)

Authorize the key on your server first:

```sh
sd ssh-copy-id user@host       # appends ~/.ssh/id_sod_mldsa65.pub to the server
ssh user@host          # Touch ID on connect
```

## Advanced usage

**Generate a key.** The default `~/.ssh/id_sod_mldsa65` never collides with your normal
`id_ecdsa`/`id_ed25519`. Or put it anywhere:

```sh
sd ssh-keygen                              # -> ~/.ssh/id_sod_mldsa65 (+ id_sod_mldsa65.pub)
sd ssh-keygen -f ~/keys/work -C "me@work"  # -> ~/keys/work  (+ work.pub)
sd ssh-keygen -y -f ~/keys/work            # reprint the .pub line from a handle
```

**Run the agent.** `sd install` is the recommended path: it installs a per-user
LaunchAgent that keeps the agent on the fixed socket `~/.ssh/sod-mldsa65-agent.sock` across
logins (serving `~/.ssh/id_sod_mldsa65` automatically), then prints the commands to point your
shell at it. `sd uninstall` reverses it.

```sh
sd install                    # agent at login + the SSH_AUTH_SOCK line for your shell
sd uninstall                  # remove the LaunchAgent
```

Prefer a throwaway agent in the current shell instead (no LaunchAgent)? Use the faithful
`ssh-agent` form:

```sh
eval "$(sd ssh-agent)"        # sh/zsh/bash/csh/fish auto-detected (-s / -c to force)
sd ssh-agent -k               # stop it
```

**Point `ssh` at the agent.** `SSH_AUTH_SOCK` names a *single* agent, so you choose
whether sod is your only agent or coexists with another (1Password, Secretive, …):

*Use sod everywhere* — add the line `sd install` printed to your shell startup file:

| shell | file | line |
|---|---|---|
| zsh | `~/.zshrc` | `export SSH_AUTH_SOCK="$HOME/.ssh/sod-mldsa65-agent.sock"` |
| bash | `~/.bash_profile` | `export SSH_AUTH_SOCK="$HOME/.ssh/sod-mldsa65-agent.sock"` |
| fish | `~/.config/fish/config.fish` | `set -gx SSH_AUTH_SOCK "$HOME/.ssh/sod-mldsa65-agent.sock"` |

*Use sod for some hosts only* — leave `SSH_AUTH_SOCK` alone and route per-host in
`~/.ssh/config`, so your other agent keeps serving everything else:

```
Host git.example.com
    IdentityAgent ~/.ssh/sod-mldsa65-agent.sock

Host prod
    HostName prod.example.com
    IdentityAgent ~/.ssh/sod-mldsa65-agent.sock
    IdentityFile  ~/.ssh/id_sod_mldsa65.pub      # pin this key…
    ForwardAgent no
    PubkeyAlgorithms ssh-mldsa-65
    IdentitiesOnly yes                   # …and offer only it
```

**Load / list / unload keys** (the agent already serves `~/.ssh/id_sod_mldsa65`; these manage
*extra* keys or drop the default — no PIN prompt, unlike stock `ssh-add -s`):

```sh
sd ssh-add ~/keys/work        # load an additional handle
sd ssh-add -l                 # list fingerprints   (-L for full public keys)
sd ssh-add -d ~/keys/work     # unload one          (-D to unload all, incl. id_sod_mldsa65)
```

**Authorize and connect.** Put the `.pub` on the server, then connect:

```sh
sd ssh-copy-id user@host       # appends ~/.ssh/id_sod_mldsa65.pub to the server
ssh user@host                  # Touch ID on connect
```

**Interop with PKIX-SSH tooling.** `sd ssh-add` is just a convenience client;
the agent also speaks to PKIX-SSH `ssh-add`, which loads Secure-Enclave handles via its
smartcard messages:

```sh
ssh-add -s ~/.ssh/id_sod_mldsa65       # press Enter at the PKCS#11 PIN prompt — the SE ignores it
ssh-add -e ~/.ssh/id_sod_mldsa65       # unload      (ssh-add -l / -L to list)
```

**Constrained adds are refused, not faked.** sod does not enforce `ssh-add` key
constraints — destination (`-h`), lifetime (`-t`), or confirm (`-c`) — so it *rejects*
an add that carries them rather than silently serving an unconstrained key under a
constraint it won't honor. (`ssh-add -h` is the agent-side defense against
agent-forwarding abuse; honoring it for real isn't implemented, so we fail loudly instead
of giving a false sense of it.) Touch ID still gates every signature regardless.

```sh
ssh-add -h relay.example.com -s ~/.ssh/id_sod_mldsa65   # refused: "agent refused operation"
ssh-add -s ~/.ssh/id_sod_mldsa65                        # add without constraints — works
```

### Agent forwarding

Set `ForwardAgent no` with PKIX-SSH 20.1. It does not send the
`session-bind@openssh.com` extension, so the agent cannot distinguish a forwarded
request from a local request. For clients that send the extension, sod refuses forwarded
requests by default. ProxyJump allows a connection through a bastion with forwarding disabled.

### Git signing

`sd setup-git-signing` requires a Git SSHSIG helper that understands both
`ssh-mldsa-65` and `ssh-keygen -Y`. PKIX-SSH 20.1 supports SSH login but lacks
`-Y`. The setup command checks the helper before writing Git configuration.
GitHub authentication and its Verified badge are outside the tested 0.3 workflow.

## How it works

```
sd ssh-keygen ──► Secure Enclave generates an ML-DSA-65 key
                   └─► ~/.ssh/id_sod_mldsa65      (opaque handle, no usable secret)
                       ~/.ssh/id_sod_mldsa65.pub  (ssh-mldsa-65 ...)

ssh ──unix socket──► sd ssh-agent ──► Secure Enclave signs  ──► Touch ID
   (ssh-agent proto)  (holds handles)    (private key never leaves the SE)
```

The handle stores the public key alongside the wrapped private key so listing never prompts.
At sign time, the agent checks that the wrapped key matches the advertised public key. Deleting the handle file orphans the key — there is
no keychain item to clean up, because the blob is the only reference to it.

## Security model

- The private key is generated in and never leaves the Secure Enclave. The handle is
  the public key and CryptoKit `dataRepresentation` — a device-bound, SEP-wrapped blob with no usable
  secret; only this Mac's SE can use it.
- `.userPresence` = Touch ID with passcode fallback, durable across re-enrollment.
- Reading the public key is prompt-free. Creating or using the protected private key may require user interaction.
- **The Touch ID sheet names the request.** The reason line is derived from what is being
  signed and who asked: `sign a git commit or tag in <repo>` (the repo found from the requesting
  process's working directory) or `log in to <host> (<address>) over SSH` (the host from the
  requesting `ssh` command line, and the address of the TCP connection that `ssh` actually
  holds — read from its one established socket while it authenticates; a ProxyJump'd
  destination has none of its own, so it shows the name alone). All of that context is
  informational — it comes from the requesting process, which anything
  running as you could fake — so treat it as a guard against a mistimed tap, not as a security
  control. Forwarded connections get the generic wording.
- Use `ForwardAgent no` with PKIX-SSH 20.1. See [Agent forwarding](#agent-forwarding).
- No keychain item, no keychain access group, no entitlements — which is also why a
  plain Developer-ID signature notarizes cleanly. See [`SECURITY.md`](SECURITY.md) to
  report a vulnerability.

## Development & testing (no Touch ID)

All SE operations sit behind a `KeyBackend` seam. A build-time mock (a plain in-process
ML-DSA-65 key — real signatures, no SE, no Touch ID) runs the whole flow without a finger:

```sh
SE_SSH_MOCK=1 swift run sod-tests              # wire + keystore + agent unit suites
bash scripts/selftest.sh --mock                # PKIX-SSH challenge and authenticated login
```

The mock is compiled **only** when `SE_SSH_MOCK` is set, so it is physically absent
from any release build (which prints a loud warning if you somehow build one). See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the build, test, and lint commands.

### Hands-on Secure Enclave test

Run `make test-hardware` from a local terminal on your Mac. The suite builds a
production binary and uses disposable keys, an isolated agent and a pinned PKIX-SSH
server over pipes. The first run builds PKIX-SSH 20.1 in `.build/interop` using
Homebrew's `openssl@3` (3.5+). To reuse an existing build directory containing
`ssh`, `sshd`, `ssh-add` and `ssh-keygen`, set `PKIXSSH_BIN` to its absolute path.

1. Approve key enrollment if macOS requests it. Public extraction and listing must show no prompt.
2. Approve the first challenge. Cancel the second. The verifier must report failure for the canceled request.
3. Approve the fresh login prompt. The test pins `ssh-mldsa-65` for both user and host
   keys and `mlkem768x25519-sha256` for key exchange. After unloading, another signing
   request must fail without a prompt. Confirm the observed prompts when the suite asks.

## Project layout

- `Sources/SSHWire/` — pure SSH wire format (uint32/string, ML-DSA-65 blobs,
  ssh-agent framing). No SE imports; fully unit-tested.
- `Sources/SEKeyStore/` — `KeyBackend`, `SecureEnclaveBackend`, gated `MockMLDSA65Backend`,
  the handle-file format, and provider resolution.
- `Sources/SodKit/` — the keygen/agent/add command logic + argument parsing.
- `Sources/sod/` — the thin `@main` entry point.
- `Tests/SodTests/`, `scripts/`, `packaging/`, `man/`, `docs/` — tests, build &
  packaging, the man page, and design notes (`docs/PLAN.md`, `docs/M0-RESULT.md`).

## License

[MIT](LICENSE) © Botanica Software Labs. A Botanica Software Labs product.

_**sod** is provided free of charge and as-is — no warranty, and no liability on our part. See the [MIT License](LICENSE) for the full terms._

<a href="https://botanica.consulting"><img src="docs/assets/botanica-square.png" width="64" alt="Botanica Software Labs"></a>

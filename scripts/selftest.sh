#!/usr/bin/env bash
# Unprivileged PKIX-SSH integration test using one disposable client key and a pinned
# ML-DSA-65 host key. sshd runs in inetd mode over pipes, without a listening port.
set -euo pipefail
cd "$(dirname "$0")/.."
mode="${1:---mock}"
case "$mode" in
    --mock) export SE_SSH_MOCK=1 ;;
    --hardware)
        [[ -t 0 ]] || { echo "Run --hardware from a terminal to answer the Touch ID prompts." >&2; exit 2; }
        unset SE_SSH_MOCK ;;
    *) echo "Usage: $0 [--mock|--hardware]" >&2; exit 2 ;;
esac
peer="${PKIXSSH_BIN:-$PWD/.build/interop/pkixssh-20.1}"
[[ -n "${PKIXSSH_BIN:-}" ]] || bash scripts/build-pkixssh-test.sh
for tool in ssh sshd ssh-keygen ssh-add; do
    [[ -x "$peer/$tool" ]] || { echo "Missing PKIX-SSH $peer/$tool" >&2; exit 1; }
done
bash scripts/gen-version.sh
scratch=".build/selftest-${mode#--}"
swift build --scratch-path "$scratch" -c release --product sd
sd="$(swift build --scratch-path "$scratch" -c release --show-bin-path)/sd"
umask 077
tmp="$(mktemp -d /tmp/sod-test.XXXXXXXX)"
export SSH_AUTH_SOCK="$tmp/agent.sock"
agent_pid=
cleanup() {
    if [[ -n "$agent_pid" ]]; then
        kill "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
# The preflight must work before a key or agent exists.
PATH="$peer:$PATH" "$sd" doctor --ssh
if [[ "$mode" == --mock ]]; then
    mkdir "$tmp/bin"
    expect_doctor_failure() {
        if PATH="$1" "$sd" doctor --ssh >"$tmp/doctor.log" || ! grep -Fq "$2" "$tmp/doctor.log"; then
            cat "$tmp/doctor.log" >&2
            echo "Expected doctor to fail and report: $2" >&2; exit 1
        fi
    }
    expect_doctor_failure "$tmp/bin" "No ssh executable found on PATH"
    cat > "$tmp/bin/ssh" <<'CLIENT'
#!/bin/sh
[ "$#" -eq 2 ] && [ "$1" = -Q ] && [ "$2" = key ] || exit 2
printf '%s\n' ssh-mldsa44-ed25519 ssh-mldsa-65-cert-v01@openssh.com x509v3-mldsa-65
CLIENT
    chmod 700 "$tmp/bin/ssh"
    expect_doctor_failure "$tmp/bin:$peer" "$tmp/bin/ssh does not list ssh-mldsa-65"
    (cd "$tmp" && expect_doctor_failure "bin:$peer" "PATH selects the relative path bin/ssh")
    printf '%s\n' 'echo ssh-mldsa-65' 'exit 7' >> "$tmp/bin/ssh"
    expect_doctor_failure "$tmp/bin" "$tmp/bin/ssh -Q key failed (status 7)"
fi
key="$tmp/identity"
printf 'SOD-HANDLE-v1\001old-fixture' > "$tmp/legacy"
if "$sd" ssh-keygen -y -f "$tmp/legacy"; then echo "Accepted a 0.2 handle" >&2; exit 1; fi
if "$sd" ssh-keygen -t ecdsa -f "$key"; then echo "Accepted a P-256 request" >&2; exit 1; fi
if [[ "$mode" == --hardware ]]; then
    echo "Create a disposable enclave key. Approve enrollment if macOS asks."
fi
"$sd" ssh-keygen -t ssh-mldsa-65 -f "$key" -C selftest
"$sd" ssh-keygen -y -f "$key" -C selftest | cmp - "$key.pub"
[[ "$(stat -f '%Lp' "$key")" == 600 ]]
"$peer/ssh-keygen" -lf "$key.pub"
"$sd" ssh-agent -d -a "$SSH_AUTH_SOCK" >"$tmp/agent.log" 2>&1 &
agent_pid=$!
for ((i=0; i<100; i++)); do
    [[ -S "$SSH_AUTH_SOCK" ]] && break
    sleep 0.05
done
"$sd" ssh-add -D
if "$sd" ssh-add "$tmp/legacy"; then echo "Loaded a 0.2 handle" >&2; exit 1; fi
"$sd" ssh-add "$key"
"$sd" ssh-add -L | cmp - "$key.pub"
"$peer/ssh-add" -L | cmp - "$key.pub"
if [[ "$mode" == --hardware ]]; then
    echo "Listing and extracting the public key above should have required zero approvals."
    echo "APPROVE the next signature request."
fi
"$peer/ssh-add" -T "$key.pub"
if [[ "$mode" == --hardware ]]; then
    echo "CANCEL the next signature request. A successful signature here fails the test."
    if "$peer/ssh-add" -T "$key.pub"; then echo "Cancellation produced a signature" >&2; exit 1; fi
    echo "APPROVE one fresh prompt for SSH authentication."
fi
"$peer/ssh-keygen" -q -t ssh-mldsa-65 -N '' -f "$tmp/host"
printf 'sod-test %s\n' "$(cat "$tmp/host.pub")" > "$tmp/known_hosts"
cat > "$tmp/sshd_config" <<CONFIG
HostKey "$tmp/host"
AuthorizedKeysFile "$key.pub"
HostKeyAlgorithms ssh-mldsa-65
PubkeyAlgorithms ssh-mldsa-65
KexAlgorithms mlkem768x25519-sha256
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowAgentForwarding no
PermitUserRC no
CONFIG
# ProxyCommand is interpreted by the user's shell. Keep paths out of shell syntax.
export SOD_TEST_SSHD="$peer/sshd" SOD_TEST_CONFIG="$tmp/sshd_config"
result="$("$peer/ssh" -F /dev/null -a -T -i "$key.pub" \
    -o 'ProxyCommand="$SOD_TEST_SSHD" -i -e -f "$SOD_TEST_CONFIG"' \
    -o IdentitiesOnly=yes -o BatchMode=yes -o PreferredAuthentications=publickey \
    -o HostKeyAlgorithms=ssh-mldsa-65 -o PubkeyAlgorithms=ssh-mldsa-65 \
    -o KexAlgorithms=mlkem768x25519-sha256 -o StrictHostKeyChecking=yes \
    -o "UserKnownHostsFile=$tmp/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    sod-test 'printf sod-authenticated')"
[[ "$result" == sod-authenticated ]]
"$sd" ssh-add -D
if "$peer/ssh-add" -T "$key.pub"; then echo "Unloaded key still signed" >&2; exit 1; fi
if [[ "$mode" == --hardware ]]; then
    read -r -p "After enrollment: zero listing prompts, one per signing attempt, zero after unload? [y/N] " observed
    [[ "$observed" == [yY] ]] || { echo "Prompt behavior unverified" >&2; exit 1; }
fi
echo "PASS (${mode#--}): key generation, listing, challenge verification, SSH login and unload"

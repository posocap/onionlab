#!/bin/sh
# End-to-end test of a held-back install, run as root INSIDE a disposable
# systemd container (see run.sh --publish-delay). The point of this path is
# that it needs no Tor network at all: tor must create both services and
# connect to nothing.
#
# Env: EXTRA_INSTALL_ARGS (optional)
set -eu

SRC=/src
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
step() { printf '\n==== %s\n' "$*"; }

step "authorized key for root (so SSH hardening can disable passwords)"
mkdir -p /root/.ssh && chmod 700 /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF8eNLcJ1Wkx3oX9WkxG2tXvYFq2v7n4lE0Yq8j3Jm1Q test@ci" \
  > /root/.ssh/authorized_keys
[ -n "${BUNDLE_PUBKEY:-}" ] && echo "$BUNDLE_PUBKEY bundle-signer" >> /root/.ssh/authorized_keys
command -v ssh-keygen >/dev/null && ssh-keygen -A >/dev/null 2>&1 || true

step "hold the service back and give SSH its own onion"
sed -i 's|^publish_delay = .*|publish_delay = random 1h-2h|' "$SRC/config/onionlab.ini"
sed -i 's|^ssh_onion = .*|ssh_onion = yes|' "$SRC/config/onionlab.ini"
grep -q '^publish_delay = random 1h-2h' "$SRC/config/onionlab.ini" || fail "config not set"
grep -q '^ssh_onion = yes' "$SRC/config/onionlab.ini" || fail "config not set"

step "install (non-interactive)"
# shellcheck disable=SC2086
"$SRC/install.sh" -y ${EXTRA_INSTALL_ARGS:-} > /tmp/install.out 2>&1 \
  || { cat /tmp/install.out; fail "install"; }
grep -q "NOT published yet" /tmp/install.out || { cat /tmp/install.out; fail "no hold reported"; }
ADDR=$(sed -n 's|^.*Onion address : http://\([a-z2-7]*\.onion\).*|\1|p' /tmp/install.out | head -1)
[ -n "$ADDR" ] || { cat /tmp/install.out; fail "no address printed"; }
pass "installed, address reserved but not published: $ADDR"

step "the address exists on disk, for both services"
[ "$(cat /var/lib/onionlab-tor/hs/hostname)" = "$ADDR" ] || fail "site hostname mismatch"
SSH_ADDR=$(cat /var/lib/onionlab-tor/hs-ssh/hostname) || fail "no administration onion"
case "$SSH_ADDR" in *.onion) : ;; *) fail "bad administration address: $SSH_ADDR" ;; esac
[ "$SSH_ADDR" != "$ADDR" ] || fail "the two services share one address"
pass "administration onion: $SSH_ADDR"

step "the administration onion is client-authorized"
ls /var/lib/onionlab-tor/hs-ssh/authorized_clients/*.auth >/dev/null 2>&1 \
  || fail "no client key for the administration onion"
grep -q "descriptor:x25519:" /tmp/install.out || fail "the client key was not printed"
grep -q "^HiddenServicePort 22 127.0.0.1:" /etc/onionlab/torrc || fail "SSH port not forwarded"
pass "client key issued and printed once"

step "tor is running with the network switched off"
systemctl is-active --quiet onionlab-tor || fail "tor not running"
grep -qx "DisableNetwork 1" /etc/onionlab/torrc || fail "DisableNetwork missing from torrc"
journalctl -u onionlab-tor --no-pager | grep -q "DisableNetwork is set" \
  || fail "tor did not report DisableNetwork"
journalctl -u onionlab-tor --no-pager | grep -q "Delaying directory fetches" \
  || fail "tor fetched directory information anyway"
journalctl -u onionlab-tor --no-pager | grep -q "Bootstrapped 100%" \
  && fail "tor bootstrapped while the service is held back"
pass "no guard contacted, nothing published"

step "nothing on the wire from tor's user"
# Every socket tor's user holds must be local (the control socket only).
for pid in $(systemctl show -p MainPID --value onionlab-tor); do
  [ "$pid" != 0 ] || fail "no tor pid"
  ss -tanp 2>/dev/null | grep -E "pid=$pid\b" | grep -vE '127\.0\.0\.1|\[::1\]' \
    && fail "tor holds a non-local socket"
done
pass "tor holds no remote socket"

step "status reports the schedule instead of failing"
onionlab status > /tmp/status.out 2>&1 || { cat /tmp/status.out; fail "status reported failures"; }
grep -q "NOT published yet: goes live" /tmp/status.out || { cat /tmp/status.out; fail "no go-live time"; }
grep -q "SSH reachable over Tor at $SSH_ADDR" /tmp/status.out \
  || { cat /tmp/status.out; fail "administration onion not reported"; }
pass "status clean while held back"

step "the watchdog does not publish before the time"
onionlab check --heal || fail "check reported problems"
grep -qx "DisableNetwork 1" /etc/onionlab/torrc || fail "the watchdog published early"
pass "watchdog left it alone"

step "publish before the time needs --now"
onionlab publish > /tmp/publish.out 2>&1 && fail "publish went ahead without --now"
grep -q "Run with --now" /tmp/publish.out || { cat /tmp/publish.out; fail "no hint to use --now"; }
grep -qx "DisableNetwork 1" /etc/onionlab/torrc || fail "torrc changed anyway"
pass "a scheduled service is not published by accident"

step "re-running the install keeps the same go-live time"
DUE=$(python3 -c "import json;print(json.load(open('/var/lib/onionlab/state.json'))['publish_at'])")
# shellcheck disable=SC2086
"$SRC/install.sh" -y ${EXTRA_INSTALL_ARGS:-} > /tmp/install2.out 2>&1 \
  || { cat /tmp/install2.out; fail "second install"; }
DUE2=$(python3 -c "import json;print(json.load(open('/var/lib/onionlab/state.json'))['publish_at'])")
[ "$DUE" = "$DUE2" ] || fail "the go-live time moved ($DUE -> $DUE2)"
grep -qx "DisableNetwork 1" /etc/onionlab/torrc || fail "the second install published it"
pass "go-live time unchanged by a re-install"

step "uninstall"
onionlab uninstall -y --purge > /tmp/uninstall.out 2>&1 || { cat /tmp/uninstall.out; fail "uninstall"; }
pass "uninstalled"

printf '\n\033[32mAll held-back install checks passed.\033[0m\n'

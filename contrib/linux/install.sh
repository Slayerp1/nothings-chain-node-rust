#!/bin/sh
# Install the Nothings node on a Linux server as a systemd service.
#
#   sudo sh install.sh ./nothings          # the binary for this machine (x86_64 or aarch64)
#
# What it does, and nothing else:
#   - creates the system user `nothings` (no login shell) and /var/lib/nothings (mode 0700)
#   - copies the binary to /usr/local/bin/nothings
#   - adds /usr/local/bin/nothingsctl: runs `nothings` as that user on that folder
#   - installs nothings.service and /etc/default/nothings (kept if it exists)
# It does not create a wallet or start the node: see the lines it prints at the end.
set -eu

BIN=${1:-./nothings}
HERE=$(cd "$(dirname "$0")" && pwd)
DATA=/var/lib/nothings

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run it as root, for example: sudo sh install.sh ./nothings" >&2
    exit 1
fi
if [ ! -f "$BIN" ]; then
    echo "error: no binary at $BIN; pass its path as the first argument" >&2
    exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
    echo "error: this system has no systemd; run \`nothings node\` under your own service manager" >&2
    exit 1
fi
chmod +x "$BIN"
if ! "$BIN" --version >/dev/null 2>&1; then
    echo "error: $BIN does not run here (wrong processor? x86_64 and aarch64 builds differ)" >&2
    exit 1
fi

if ! id nothings >/dev/null 2>&1; then
    NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
    useradd --system --home-dir "$DATA" --no-create-home --shell "$NOLOGIN" nothings
fi
install -d -m 0700 -o nothings -g nothings "$DATA"
install -m 0755 "$BIN" /usr/local/bin/nothings

cat > /usr/local/bin/nothingsctl <<'WRAP'
#!/bin/sh
# `nothings` as the service user, on the service's data folder: nothingsctl status, send, ...
# NOTHINGS_TESTNET=1 (or NOTHINGS_REGTEST=1) in /etc/default/nothings puts the service and
# this command on the test network (or the private one): both always talk to the same node.
T=$(sed -n 's/^NOTHINGS_TESTNET=//p' /etc/default/nothings 2>/dev/null | tr -d '"' | tail -n 1)
R=$(sed -n 's/^NOTHINGS_REGTEST=//p' /etc/default/nothings 2>/dev/null | tr -d '"' | tail -n 1)
if [ "$(id -un)" = nothings ]; then
    exec env NOTHINGS_DIR=/var/lib/nothings NOTHINGS_TESTNET="$T" NOTHINGS_REGTEST="$R" /usr/local/bin/nothings "$@"
fi
exec sudo -u nothings env NOTHINGS_DIR=/var/lib/nothings NOTHINGS_TESTNET="$T" NOTHINGS_REGTEST="$R" /usr/local/bin/nothings "$@"
WRAP
chmod 0755 /usr/local/bin/nothingsctl

install -m 0644 "$HERE/nothings.service" /etc/systemd/system/nothings.service
if [ ! -f /etc/default/nothings ]; then
    cat > /etc/default/nothings <<'CONF'
# Options for `nothings node` (see `nothings help node`). After a change:
#   sudo systemctl restart nothings
NOTHINGS_ARGS=""
# Mining on the processor, for example:
# NOTHINGS_ARGS="--mine --threads 4"
CONF
    chmod 0644 /etc/default/nothings
fi
systemctl daemon-reload

echo
/usr/local/bin/nothings --no-color --version
echo
echo "Installed. Next steps:"
if [ ! -f "$DATA/wallet.phrase" ]; then
    echo "  1. Create the wallet (write the 24 words on paper):"
    echo "       sudo nothingsctl wallet new"
    echo "     or restore one:  sudo nothingsctl wallet restore"
fi
echo "  2. Start the node now and at every boot:"
echo "       sudo systemctl enable --now nothings"
echo "  3. Open TCP port 9000 in the firewall so other nodes can connect, for example:"
echo "       sudo ufw allow 9000/tcp"
echo "  Then: sudo nothingsctl status | journalctl -u nothings -f | sudo nothingsctl help"

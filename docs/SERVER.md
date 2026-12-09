# Running a node on a Linux server

This guide installs the `nothings` node on a Linux server as a background service that starts
with the machine, keeps the chain, connects to other nodes and, if you want, mines.

The node is a single file with no dependencies. The Linux builds are static (musl), so the same
file runs on any distribution (Ubuntu, Debian, Fedora, ...) of the same processor type.
Everything is done in the terminal: there is no web page, and the only port open to the
internet is the peer port (9000).

**Pick the archive** from the [Releases](https://github.com/ailewang/nothings-chain-node-rust/releases) page:

| Server | Archive |
|---|---|
| Intel or AMD, 64-bit (`uname -m` says `x86_64`) | `nothings-<version>-linux-x86_64.tar.gz` |
| ARM, 64-bit (`aarch64`: Ampere, Graviton, Raspberry Pi 4/5 with a 64-bit system) | `nothings-<version>-linux-aarch64.tar.gz` |

The release files mine on the processor only. To mine on a graphics card, build the node on
the server itself (see [Mining on a graphics card](#mining-on-a-graphics-card)).

## Install as a service (systemd)

```sh
tar xzf nothings-0.3.0-linux-x86_64.tar.gz
cd nothings-0.3.0-linux-x86_64
sudo sh install.sh ./nothings        # install the node and the service
sudo nothingsctl wallet new          # create a wallet (or: sudo nothingsctl wallet restore)
sudo systemctl enable --now nothings # start it now and at every boot
sudo ufw allow 9000/tcp              # let other nodes connect (or your firewall's equivalent)
```

**Check that it works:** after a minute, `sudo nothingsctl status` should show peers and a
growing height.

What `install.sh` does, and nothing else:

- creates the system user `nothings` (it cannot log in) and the data folder
  `/var/lib/nothings`, readable by that user only;
- copies the node to `/usr/local/bin/nothings`;
- adds `nothingsctl`, which runs `nothings` as that user on that folder;
- installs the service with a strict sandbox: no access to home folders, a read-only system,
  no devices, no new privileges.

Everyday commands:

```sh
sudo nothingsctl status              # height, peers, mining, balance
sudo nothingsctl peers
sudo nothingsctl history
sudo nothingsctl send ADDRESS 1.5    # shows the fee and asks first
sudo nothingsctl send ADDRESS 1.5 --fee fast   # slow, normal (default), fast or a rate
sudo nothingsctl mining on|off
journalctl -u nothings -f            # the node's own lines
sudo systemctl stop nothings         # stops cleanly (TERM), saves its state
```

Options of the node, such as mining, go in `/etc/default/nothings`:

```sh
NOTHINGS_ARGS="--mine --threads 4"   # mine with 4 processor threads
```

**A node for the public test network** (coins have no value; this is what the project needs
before launch): put `NOTHINGS_TESTNET=1` in `/etc/default/nothings` *before* `nothingsctl wallet
new`, open port 19100 instead of 9000 (`sudo ufw allow 19100/tcp`), and restart the service.
`nothingsctl` follows the same setting. If the node stays online, add it to the seed list:
[contrib/seeds](../contrib/seeds/README.md).

then `sudo systemctl restart nothings`. `nothings help node` lists every option.

**Keep the wallet safe.** The 24 words are stored in `/var/lib/nothings/wallet.phrase`
without a password by default: anyone with root on the server can spend from it. `sudo
nothingsctl wallet password` sets one; it is then asked for before every payment and before the
words are shown, and a copy of the file is useless without it. Keep only what you need
on a server wallet, and keep the 24 words on paper, not on the server.

## Without systemd, or for a quick try

```sh
./nothings wallet new
./nothings node                            # accepts peers on port 9000; Ctrl-C stops it
./nothings status                          # from a second terminal
```

The data folder is `~/.nothings` unless `--dir` or `NOTHINGS_DIR` says otherwise.

## Building the Linux files

From any machine with Rust, Windows included (no C compiler is needed):

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo build --release --no-default-features --bin nothings --target x86_64-unknown-linux-musl
cargo build --release --no-default-features --bin nothings --target aarch64-unknown-linux-musl
```

`--no-default-features` leaves out the desktop app and its window libraries.
`.cargo/config.toml` links with `rust-lld`.

On the server itself, a native build (needed for GPU mining, see below):

```sh
cargo build --release --no-default-features --bin nothings
```

## Peers and the firewall

The node connects out to 10 other nodes by itself (8 ordinary connections and 2 that carry
only nonblocks) and accepts up to 115 incoming connections on TCP port 9000, the same shape as
Bitcoin Core. `--listen` picks another address or port; `--no-listen` stops it accepting.

- **Firewall:** `sudo ufw allow 9000/tcp`, and at a cloud provider open the port in its
  security group (firewall rules of the provider) too.
- **Public address:** the node learns it from the nodes it connects to and announces it by
  itself, also after it changes. `nothingsctl status` shows it as `reachable`.
- **Behind a home router:** forward port 9000 to the machine in the router's settings. Without
  that the node still works fully; it just takes no incoming connections.

## Mining on a graphics card

GPU mining uses OpenCL, so it works with NVIDIA, AMD and Intel cards. The static release builds
cannot load the OpenCL library; build the node on the server itself.

1. **The driver and its OpenCL part** (Ubuntu 24.04 shown):

   | Card | Packages |
   |---|---|
   | NVIDIA | `sudo ubuntu-drivers install` (or `nvidia-driver-570-server`), then `sudo apt install ocl-icd-libopencl1` |
   | AMD | ROCm from AMD's repository: `sudo apt install rocm-opencl-runtime`; add the user to the `render` and `video` groups |
   | Intel | `sudo apt install intel-opencl-icd` |

   Reboot, then check that the card is listed: `sudo apt install clinfo && clinfo -l`.

2. **Build** (Rust from <https://rustup.rs>, plus `sudo apt install build-essential ocl-icd-opencl-dev`):

   ```sh
   git clone https://github.com/ailewang/nothings-chain-node-rust
   cd nothings-chain-node-rust
   cargo build --release --no-default-features --bin nothings
   sudo sh contrib/linux/install.sh target/release/nothings
   ```

3. **Let the service see the card.** The service blocks devices by default. Add a drop-in with
   `sudo systemctl edit nothings`:

   ```
   [Service]
   PrivateDevices=false
   SupplementaryGroups=video render
   MemoryDenyWriteExecute=false
   ```

   `PrivateDevices=false` shows the node the card's device files (`/dev/nvidia*`, or
   `/dev/dri` and `/dev/kfd` for AMD); `MemoryDenyWriteExecute` must be off because the
   driver compiles the mining kernel at run time. The rest of the sandbox stays.

4. **Turn it on** in `/etc/default/nothings`, then `sudo systemctl restart nothings`:

   ```
   NOTHINGS_ARGS="--mine --gpu"            # GPU only
   NOTHINGS_ARGS="--mine --gpu --threads 2" # GPU and two CPU threads
   ```

   `journalctl -u nothings -f` shows the card's name when mining starts, or why the card could
   not be used (the miner then stays on the CPU). `nothingsctl status` shows the hash rate.

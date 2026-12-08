# Running a node on a Linux server

The node is one file with no dependencies: the Linux builds are static (musl), so the same
file runs on any distribution of the same processor type. Everything is done in the terminal;
there is no web page and no port open to the internet other than the peer port you choose.

| Server | Archive |
|---|---|
| Intel or AMD, 64-bit (`uname -m` says `x86_64`) | `nothings-<version>-linux-x86_64.tar.gz` |
| ARM, 64-bit (`aarch64`: Ampere, Graviton, Raspberry Pi 4/5 with a 64-bit system) | `nothings-<version>-linux-aarch64.tar.gz` |

The static builds mine on the processor only. Mining on a graphics card under Linux needs a
native build (below) and the OpenCL driver of the card.

## Install as a service (systemd)

```
tar xzf nothings-0.2.0-linux-x86_64.tar.gz
cd nothings-0.2.0-linux-x86_64
sudo sh install.sh ./nothings
sudo nothingsctl wallet new          # or: sudo nothingsctl wallet restore
sudo systemctl enable --now nothings
sudo ufw allow 9000/tcp              # let other nodes connect (or your firewall's equivalent)
```

`install.sh` creates the system user `nothings` and the data folder `/var/lib/nothings`
(readable by that user only), copies the binary to `/usr/local/bin`, and installs the service
with a strict sandbox: no home folders, a read-only system, no devices, no new privileges.
`nothingsctl` runs `nothings` as that user on that folder.

```
sudo nothingsctl status              # height, peers, mining, balance
sudo nothingsctl peers
sudo nothingsctl history
sudo nothingsctl send ADDRESS 1.5    # shows the fee and asks first
sudo nothingsctl mining on|off
journalctl -u nothings -f            # the node's own lines
sudo systemctl stop nothings         # stops cleanly (TERM), saves its state
```

Options of the node, such as mining, go in `/etc/default/nothings`:

```
NOTHINGS_ARGS="--mine --threads 4"
```

then `sudo systemctl restart nothings`. `nothings help node` lists the options.

The wallet phrase sits in `/var/lib/nothings/wallet.phrase` without a password; anyone with
root on the server can spend from it. Keep only what you need on a server wallet, and keep the
24 words on paper, not on the server.

## Without systemd, or for a quick try

```
./nothings wallet new
./nothings node                            # accepts peers on port 9000; Ctrl-C stops it
./nothings status                          # from a second terminal
```

The data folder is `~/.nothings` unless `--dir` or `NOTHINGS_DIR` says otherwise.

## Building the Linux files

From any machine with Rust, Windows included (no C compiler is needed):

```
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo build --release --no-default-features --bin nothings --target x86_64-unknown-linux-musl
cargo build --release --no-default-features --bin nothings --target aarch64-unknown-linux-musl
```

`--no-default-features` leaves out the desktop app and its window libraries.
`.cargo/config.toml` links with `rust-lld`.

On the server itself, a native build (needed for GPU mining, see below):

```
cargo build --release --no-default-features --bin nothings
```

## Peers and the firewall

A node accepts peers on TCP port 9000 by default (`--listen` picks another address,
`--no-listen` turns it off), keeps 8 ordinary outbound connections and 2 that carry nonblocks
only, and accepts up to 115 inbound: the same shape as Bitcoin Core. Open the port in the
firewall (`sudo ufw allow 9000/tcp`) and, at a cloud provider, in its security group too.

The node learns its public address from the peers it dials and announces it by itself, also
after the address changes; `nothingsctl status` shows it as `reachable`. Behind a home router
the port has to be forwarded to the machine in the router's settings; without that the node
still works fully but takes no inbound peers.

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

   ```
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

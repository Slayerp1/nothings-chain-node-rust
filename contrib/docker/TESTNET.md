# A test network in Docker

Five nodes of the private test network (regtest: a nonblock every few seconds, worthless
coins) running in Docker on this computer, to watch the network at work: payments travelling,
two miners competing, the chain splitting and joining again. Each node has its own wallet, made at its first start, and its own
data volume. Two of them mine, so they compete and the chain reorganises now and then.

```
node1 (mines) ── node2 ── node4 ── node5
   └──────── node3 (mines) ──┘
```

Needs Docker Desktop (with the WSL 2 engine) and the Rust target
`x86_64-unknown-linux-musl` (`rustup target add x86_64-unknown-linux-musl`).

## Commands (PowerShell, in this folder)

```
.\testnet.ps1 up                    # build the Linux node and start the five nodes
.\testnet.ps1 status                # height, peers, mining and balance of each node
.\testnet.ps1 logs                  # every node's lines, live (Ctrl-C to leave)
.\testnet.ps1 logs node3            # one node
.\testnet.ps1 pay node1 node5 2.5   # node1 pays node5
.\testnet.ps1 exec node2 peers      # any `nothings` command on one node
.\testnet.ps1 exec node4 history
.\testnet.ps1 down                  # stop; the chains stay for next time
.\testnet.ps1 reset                 # stop and delete all five chains and wallets
```

Mined coins can be spent after 100 nonblocks; on the test network that takes a minute or two.

## Things worth trying

- **A split and a reorganisation.** `cut node3` takes one miner off the network; node1 and
  node3 now build two different chains. After a minute, `heal node3`: the node with less work
  switches to the other chain, and its nonblocks since the split are undone (the log says so).
  `status` on every node should then show the same height and tip.
- **A node that was away.** `cut node5`, wait, `heal node5`: it catches up by itself.
- **A payment across the network.** `pay node3 node5 1` while node5 is cut: node5 sees it only
  after `heal`.
- **A restart.** `docker compose restart node2`: it keeps its chain and reconnects.
- **Bans.** A node logs every peer it bans and why; `exec node1 peers` lists the bans in force.
  On a healthy test network there are none.
- **More peers.** Copy a node block in `compose.yaml` with a new name, address and volume.
- **This computer as a peer.** node1 is also on `127.0.0.1:19001`:
  `nothings --regtest node --connect 127.0.0.1:19001` or Nothings Core started with
  `--regtest`, adding that address on the Peers tab.

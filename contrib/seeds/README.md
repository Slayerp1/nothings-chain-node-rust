# Seed nodes

A new node knows nobody. The addresses in these files are built into `nothings` and Nothings
Core: a node asks them for other addresses while its own address book is nearly empty, and
after that it finds peers by itself. A seed is a first contact, not an authority: a node checks
everything it receives, and one seed cannot make it accept anything invalid.

| File | Network | Port |
|---|---|---|
| [testnet.txt](testnet.txt) | public test network (`--testnet`) | 19100 |
| [mainnet.txt](mainnet.txt) | main network (not launched yet) | 9000 |

## Add your node

You can help if you run a node that:

- stays online most of the day, every day;
- accepts incoming connections (the port above is open in the firewall and, behind a home
  router, forwarded to the machine);
- has a public IP address that does not change, or a DNS name that follows it.

Add one line to the file, `host:port`, with a comment saying who runs it:

```
203.0.113.7:19100      # @your-github-name, Germany
seed.example.org:19100 # @your-github-name
```

Open a pull request. Before it is merged, someone checks that the node answers. If you stop
running it, open another pull request to remove the line.

A free virtual machine is enough: see [docs/SERVER.md](../../docs/SERVER.md) for the install, and
the "Free servers" section of [FAIR-LAUNCH.md](../../FAIR-LAUNCH.md).

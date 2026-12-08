//! The three networks a node can join, and what differs between them: rules (`Params`),
//! genesis, default port and the seed addresses built into the programs.
//!
//! * **mainnet**: the real chain (not launched yet).
//! * **testnet**: a public test chain anyone can join; coins have no value, difficulty
//!   starts at 1 so a processor can mine it, and it retargets every 144 nonblocks.
//! * **regtest**: a private chain on one machine for experiments and tests.
//!
//! Seed addresses come from `contrib/seeds/<network>.txt`, one `host:port` per line, built
//! into the programs at compile time. Anyone who runs a node that stays online can add it there
//! with a pull request (see `contrib/seeds/README.md`).

use crate::genesis;
use crate::nonblock::Nonblock;
use crate::params::Params;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    pub const ALL: [Network; 3] = [Network::Mainnet, Network::Testnet, Network::Regtest];

    /// Also the name of the data subfolder (`<dir>/mainnet`, `<dir>/testnet`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        }
    }

    /// The command-line flag that selects this network (empty for the main network).
    pub fn flag(self) -> &'static str {
        match self {
            Network::Mainnet => "",
            Network::Testnet => "--testnet",
            Network::Regtest => "--regtest",
        }
    }

    pub fn params(self) -> Params {
        match self {
            Network::Mainnet => Params::mainnet(),
            Network::Testnet => Params::testnet(),
            Network::Regtest => Params::regtest(),
        }
    }

    pub fn genesis(self) -> Nonblock {
        match self {
            Network::Mainnet => genesis::mainnet(),
            Network::Testnet => genesis::testnet(),
            Network::Regtest => genesis::regtest(&Params::regtest()),
        }
    }

    /// The TCP port nodes listen on unless told otherwise.
    pub fn default_port(self) -> u16 {
        match self {
            Network::Mainnet => 9000,
            Network::Testnet => 19100,
            Network::Regtest => 19000,
        }
    }

    /// Coins on this network are worth nothing (everything but the main network).
    pub fn is_test(self) -> bool {
        self != Network::Mainnet
    }

    /// Built-in seed addresses (`host:port`, a name or an IP). A node asks them for other
    /// addresses only while its own address book is nearly empty.
    pub fn seeds(self) -> Vec<String> {
        match self {
            Network::Mainnet => parse_seeds(include_str!("../contrib/seeds/mainnet.txt")),
            Network::Testnet => parse_seeds(include_str!("../contrib/seeds/testnet.txt")),
            Network::Regtest => Vec::new(),
        }
    }
}

/// One `host:port` per line; blank lines and everything after `#` are ignored. A line
/// without a port, or with anything after the address, is skipped rather than guessed at.
pub fn parse_seeds(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty() && !l.contains(char::is_whitespace))
        .filter(|l| l.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_never_mix() {
        let p: Vec<Params> = Network::ALL.iter().map(|n| n.params()).collect();
        for i in 0..3 {
            for j in i + 1..3 {
                assert_ne!(p[i].chain_id, p[j].chain_id);
                assert_ne!(p[i].magic, p[j].magic);
                assert_ne!(p[i].address_version, p[j].address_version);
                assert_ne!(Network::ALL[i].default_port(), Network::ALL[j].default_port());
                assert_ne!(Network::ALL[i].genesis().header.hash(), Network::ALL[j].genesis().header.hash());
            }
        }
        let prefixes: Vec<String> = Network::ALL.iter().map(|n| crate::address::encode(&n.params(), &[7; 32])[..4].to_string()).collect();
        assert_eq!(prefixes, ["Noth", "Ntst", "Nreg"]);
    }

    #[test]
    fn every_genesis_is_valid_for_its_own_rules() {
        for n in Network::ALL {
            let g = n.genesis();
            assert!(g.header.pow_valid(), "{}", n.name());
            assert!(crate::chain::Chain::new(n.params(), &g, g.header.time + 1).is_ok(), "{}", n.name());
        }
    }

    #[test]
    fn seed_files_parse_and_skip_what_is_not_an_address() {
        let text = "# comment\n\n1.2.3.4:9000\nseed.example.org:19100  # trailing comment\nno-port\n:9000\nhost:0\nhost:99999\ntwo words:9000\n[2001:db8::1]:9000\n";
        assert_eq!(parse_seeds(text), ["1.2.3.4:9000", "seed.example.org:19100", "[2001:db8::1]:9000"]);
        for n in Network::ALL {
            for s in n.seeds() {
                assert!(s.ends_with(&format!(":{}", n.default_port())), "{} seed {s} should use port {}", n.name(), n.default_port());
            }
        }
    }
}

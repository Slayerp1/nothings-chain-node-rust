use crate::hash::Hash256;
use crate::pow::Work;

/// Smallest unit per coin. All amounts are `u64` units.
pub const COIN: u64 = 100_000_000;
/// Hard cap on any single amount or sum of amounts.
/// Total issuance cap: 21 443 252 coins, exactly.
///
/// Sum of all nonblock subsidies is `halving_interval * (2*R - popcount(R))`
/// with `R` the initial reward in units. For `halving_interval = 200_000` and
/// `R = 5_360_813_009` that equals 2_144_325_200_000_000 units, i.e.
/// 21 443 252.00000000 coins; `total_supply_is_exact_cap` asserts it.
pub const MAX_MONEY: u64 = 21_443_252 * COIN;

#[derive(Clone, Debug)]
pub struct Params {
    /// Mixed into every signature hash: a signature is valid on one chain only.
    pub chain_id: u32,
    /// 4-byte network magic for files and P2P framing.
    pub magic: [u8; 4],
    /// 4 version bytes of Base58Check addresses, chosen so every address on
    /// this network starts with the same visible prefix (`Noth` on mainnet).
    pub address_version: [u8; 4],
    /// The easiest target the chain ever allows (the difficulty floor).
    pub pow_limit_bits: u32,
    /// Target of the genesis nonblock, and so of the whole first retarget period.
    pub genesis_bits: u32,
    pub target_spacing_secs: u64,
    pub retarget_interval: u64,
    pub halving_interval: u64,
    pub initial_reward: u64,
    pub coinbase_maturity: u64,
    pub max_nonblock_bytes: usize,
    pub max_future_secs: u64,
    pub median_time_window: usize,
    /// First nonblock of a retarget period may not be earlier than its parent
    /// by more than this (closes the time-warp attack).
    pub max_timewarp_secs: u64,
    /// Total work the best chain is known to have reached (raise it at each release, as
    /// Bitcoin Core does with `nMinimumChainWork`). Until a chain of headers shows at least
    /// this much work, no nonblock body below it is downloaded or stored, so a fresh node
    /// cannot be fed a cheap fake history. Zero means no floor yet. Raise it only together
    /// with `checkpoints`: a fresh node keeps at most a few thousand unfetched headers per
    /// peer, so the floor must not lie further ahead than that past the last checkpoint.
    pub min_chain_work: Work,
    /// Known nonblocks (height, hash) of the real chain, set at each release. A nonblock at
    /// such a height must have that hash, and once a node has it, no branch forking below it
    /// is accepted: a long fake history is refused at the first checkpoint.
    pub checkpoints: Vec<(u64, Hash256)>,
    /// A nonblock known to be valid (set at each release, normally the last checkpoint).
    /// Nonblocks on a checked chain of headers leading to it skip only the signature checks
    /// during sync; amounts, locks, time locks and everything else are still checked.
    pub assume_valid: Option<Hash256>,
    /// Rule changes miners vote in; empty until there is one.
    pub deployments: Vec<Deployment>,
}

/// Header version bits that mean "this nonblock votes with its low bits" (BIP 9).
pub const VERSIONBITS_TOP: u32 = 0x2000_0000;
pub const VERSIONBITS_MASK: u32 = 0xe000_0000;

/// A rule change voted in by miners, counted per retarget period (as BIP 9, by height).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub name: &'static str,
    /// Version bit 0..=28 that signals support.
    pub bit: u8,
    /// Height from which the vote is counted.
    pub start: u64,
    /// Height by which it must have locked in, or it fails for good.
    pub timeout: u64,
    /// Signalling nonblocks needed within one period (e.g. 1916 of 2016, 95%).
    pub threshold: u64,
}

impl Deployment {
    pub fn signals(&self, version: u32) -> bool {
        version & VERSIONBITS_MASK == VERSIONBITS_TOP && (version >> self.bit) & 1 == 1
    }
}

impl Params {
    pub fn mainnet() -> Self {
        Self {
            chain_id: 0x4e54_0001,
            magic: [0xf9, 0x4e, 0x54, 0x48],
            address_version: [0x07, 0x91, 0x45, 0x20], // "Noth..."
            pow_limit_bits: 0x1d00_ffff,               // difficulty 1
            // Difficulty ~35: one nonblock a minute for a single 2.5 GH/s graphics card, so
            // the first period cannot be raced through in an hour as at difficulty 1.
            genesis_bits: 0x1c07_506d,
            target_spacing_secs: 600,
            retarget_interval: 2016,
            halving_interval: 200_000,
            initial_reward: 5_360_813_009, // 53.60813009 coins
            coinbase_maturity: 100,
            max_nonblock_bytes: 8_000_000,
            max_future_secs: 7200,
            median_time_window: 11,
            max_timewarp_secs: 600,
            min_chain_work: Work::ZERO,
            checkpoints: Vec::new(),
            assume_valid: None,
            deployments: Vec::new(),
        }
    }

    /// The public test network: the main network's rules, with worthless coins of its own,
    /// difficulty starting at 1 (a processor can mine it), two-minute nonblocks and a
    /// retarget every 144 of them, so the difficulty follows volunteers coming and going
    /// within hours instead of weeks.
    pub fn testnet() -> Self {
        Self {
            chain_id: 0x4e54_0002,
            magic: [0xfb, 0x4e, 0x54, 0x54],
            address_version: [0x07, 0x98, 0xe8, 0x1c], // "Ntst..."
            genesis_bits: 0x1d00_ffff,
            target_spacing_secs: 120,
            retarget_interval: 144,
            ..Self::mainnet()
        }
    }

    /// Tiny, instantly-mineable parameters for tests.
    pub fn regtest() -> Self {
        Self {
            chain_id: 0x4e54_ffff,
            magic: [0xfa, 0x4e, 0x54, 0x52],
            address_version: [0x07, 0x95, 0x7e, 0x9d], // "Nreg..."
            pow_limit_bits: 0x207f_ffff,
            genesis_bits: 0x207f_ffff,
            retarget_interval: 10,
            halving_interval: 20,
            coinbase_maturity: 5,
            // Ten seconds, not ten minutes: with 600 s every burst of fast local nonblocks
            // quadrupled the difficulty each period until one graphics card could no longer
            // find any.
            target_spacing_secs: 10,
            ..Self::mainnet()
        }
    }

    /// Sum of every nonblock subsidy that will ever be created.
    pub fn total_supply(&self) -> u128 {
        (0..64u64).map(|k| u128::from(self.initial_reward >> k) * u128::from(self.halving_interval)).sum()
    }

    pub fn subsidy(&self, height: u64) -> u64 {
        let halvings = height / self.halving_interval;
        if halvings >= 64 { 0 } else { self.initial_reward >> halvings }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_supply_is_exact_cap() {
        let p = Params::mainnet();
        assert_eq!(p.total_supply(), u128::from(MAX_MONEY));
        assert_eq!(MAX_MONEY, 2_144_325_200_000_000);
        // subsidy walks down to zero and stays there
        assert_eq!(p.subsidy(0), 5_360_813_009);
        assert_eq!(p.subsidy(199_999), 5_360_813_009);
        assert_eq!(p.subsidy(200_000), 2_680_406_504);
        assert_eq!(p.subsidy(200_000 * 33), 0);
        assert_eq!(p.subsidy(u64::MAX), 0);
    }

    /// About a minute per nonblock at 2.5 GH/s; never easier than the floor.
    #[test]
    fn mainnet_starts_at_difficulty_35() {
        use crate::pow::bits_to_target;
        let p = Params::mainnet();
        let (start, floor) = (bits_to_target(p.genesis_bits).unwrap(), bits_to_target(p.pow_limit_bits).unwrap());
        assert!(start < floor);
        let tenths = (floor * 10u32) / start;
        assert!(tenths == 349u32.into() || tenths == 350u32.into(), "{tenths}");
    }

    #[test]
    fn every_network_stays_under_the_cap() {
        assert!(Params::regtest().total_supply() <= u128::from(MAX_MONEY));
    }
}

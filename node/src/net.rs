//! Which network this node belongs to, like Bitcoin's "magic bytes": 16 fixed bytes and a protocol version, mixed into every
//! DHT id and salt, every signed message, the connection proof, and the local-network announcement. Anyone may copy the code;
//! a copy that changes these is simply a different network (its records sit at other DHT places, its signatures and proofs do
//! not check here, its messages are refused), and a copy that keeps them is one more program on Grove's mainnet.

use std::sync::atomic::{AtomicBool, Ordering};

/// Mainnet: these 16 bytes (128 bits, like a UUID), chosen at random once, never to change. Longer would add
/// nothing: every tag becomes a 160-bit DHT id, and a DHT salt holds at most 64 bytes.
pub const MAINNET: [u8; 16] = [0xea, 0xcb, 0xd0, 0xdf, 0xe1, 0x0f, 0x36, 0x3f, 0x3f, 0xc7, 0x55, 0xd1, 0x80, 0xe2, 0x8c, 0x42];
/// The test network (grove-node run --network test): the same code, never mixing with mainnet.
pub const TESTNET: [u8; 16] = [0x20, 0xe8, 0x70, 0x6a, 0x4e, 0x3e, 0x7a, 0xaa, 0xdc, 0x3a, 0x13, 0xb9, 0x2c, 0xc0, 0x23, 0x87];
/// The protocol's version: raised only for a change old nodes cannot follow.
pub const PROTOCOL: u32 = 1;

static TEST: AtomicBool = AtomicBool::new(false);

pub fn use_testnet() {
    TEST.store(true, Ordering::Relaxed);
}

pub fn magic() -> [u8; 16] {
    if TEST.load(Ordering::Relaxed) { TESTNET } else { MAINNET }
}

/// The network, written out (in messages between nodes).
pub fn name() -> String {
    let hex: String = magic().iter().map(|b| format!("{b:02x}")).collect();
    format!("{hex}.{PROTOCOL}")
}

/// A tag for one use (a DHT id, a salt, a signature's domain) on this network: the magic, the version and the use.
pub fn tag(what: &str) -> Vec<u8> {
    tag_for(magic(), what)
}

fn tag_for(magic: [u8; 16], what: &str) -> Vec<u8> {
    let mut t = magic.to_vec();
    t.extend_from_slice(&PROTOCOL.to_be_bytes());
    t.extend_from_slice(what.as_bytes());
    t
}

#[cfg(test)]
mod tests {
    #[test]
    fn networks_differ() {
        assert_ne!(super::tag_for(super::MAINNET, "addr"), super::tag_for(super::TESTNET, "addr"));
        assert_ne!(super::tag_for(super::MAINNET, "addr"), super::tag_for(super::MAINNET, "names"));
        // Every tag fits a DHT salt (64 bytes at most).
        for w in ["addr", "names", "tags", "knock key", "memory work", "site proof"] {
            assert!(super::tag_for(super::MAINNET, w).len() <= 64);
        }
    }
}

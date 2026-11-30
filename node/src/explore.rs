//! Explore: the sites this node has found on the network, with each one's title, description, picture (og:image) and icon,
//! and whether it is on (active) or turned off by its owner (inactive). Nobody keeps a central list: every node with sites
//! announces itself under one DHT id; a node that explores asks those nodes which sites they have and which others they
//! know, and tells them its own. Every key it hears of is then checked in the DHT itself (its signed record), so a node that
//! lies can add nothing that is not real. A site its owner removes publishes "gone" and drops out.

use crate::{Body, boxed, text};
use anyhow::Result;
use hyper::{Request, Response, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The name a node asks another node for (TLS SNI "explore.dec").
pub const NAME: &str = "explore";
/// At most this many sites are kept (the newest stay).
const MAX: usize = 5000;
/// Keys passed on to another node at once.
const SHARE: usize = 500;
/// The share of the list one network (IPv4 /24, IPv6 /48) may fill: 1%.
const NET_SHARE: usize = MAX / 100;
/// When the list is full, one of this many least recently heard entries goes, picked at random (so nobody can tell which).
const EVICT_FROM: usize = 64;

/// The network an offering node belongs to, as kept in an entry: IPv4 /24, IPv6 /48.
fn source_net(ip: std::net::IpAddr) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => format!("4:{:x}", u32::from(v4) >> 8),
        std::net::IpAddr::V6(v6) => format!("6:{:x}", u128::from(v6) >> 80),
    }
}

#[derive(Clone, Serialize, Deserialize, Default, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    /// A signed record was seen in the DHT (until then the key is only heard of, and not shown).
    pub found: bool,
    /// On (true) or turned off by its owner (false).
    pub active: bool,
    /// One of this computer's own sites.
    #[serde(default)]
    pub own: bool,
    pub title: String,
    pub desc: String,
    /// The owner's tags (from its record) and the page's meta keywords (searchable, not shown).
    #[serde(default)]
    pub tags: Vec<crate::store::Tag>,
    #[serde(default)]
    pub keywords: String,
    /// The page's title or description was longer than Explore keeps (100 and 300 characters).
    #[serde(default)]
    pub title_cut: bool,
    #[serde(default)]
    pub desc_cut: bool,
    /// Files in the node's folder (explore/), "" when the site has none.
    pub icon: String,
    pub og: String,
    pub first_seen: u64,
    pub checked_at: u64,
    pub meta_at: u64,
    #[serde(default)]
    pub misses: u32,
    /// Found by this user's own search: never passed on to other nodes (what someone searches for stays theirs).
    #[serde(default)]
    pub searched: bool,
    /// The network of the node that told of it (IPv4 /24 or IPv6 /48, as "4:…" or "6:…"), "" when not known: one network
    /// may fill at most NET_SHARE of the list.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    /// When another node last told of it (0: never since this field came): the least recently heard go first when full.
    #[serde(default)]
    pub heard_at: u64,
}

pub struct Explore {
    pub home: PathBuf,
    entries: Mutex<BTreeMap<String, Entry>>,
    /// The window's Live switch: check every 10 seconds instead of every 2 minutes.
    pub live: AtomicBool,
    pub wake: tokio::sync::Notify,
    /// One round at a time.
    pub round: tokio::sync::Mutex<()>,
    pub checked_at: AtomicU64,
    pub status: Arc<crate::status::Status>,
    /// The part of the search index this node holds: postings by site, and sites by word.
    index: Mutex<Index>,
    /// What this node last posted for each of its own sites (its content, the nonce of its work, and when).
    pub posted: Mutex<std::collections::HashMap<String, (String, (u64, u64), u64)>>,
    /// How much each address and each network has asked of this node in this 10-minute window, against flooding.
    quotas: Mutex<Quotas>,
    /// When another node last woke a round (at most once a minute).
    last_wake: AtomicU64,
    /// A random secret of this node, so the order of search results cannot be bought by grinding keys.
    salt: [u8; 32],
    /// This node's DHT port (shared with other Grove nodes), and the Grove nodes' DHT addresses it has heard of, newest last
    /// (saved to grove-nodes.txt; at most 500).
    pub dht_port: std::sync::atomic::AtomicU16,
    grove_nodes: Mutex<Vec<std::net::SocketAddrV4>>,
    /// Grove nodes that answered this one lately (reachable): the relays a private visit can go through.
    relays: Mutex<Vec<std::net::SocketAddrV4>>,
    /// The last exchange answer as JSON, and when it was made (kept 10 seconds).
    exchange_cache: Mutex<Option<(std::time::Instant, Vec<u8>)>>,
}

#[derive(Default, Clone, Copy)]
struct Quota {
    postings: u32,
    keys: u32,
    searches: u32,
}

/// One 10-minute window of counts, per home (IPv4 address, IPv6 /64) and per network (IPv4 /24, IPv6 /32); emptied at
/// once when the window ends (no scan). Past 200,000 senders a newcomer from a network already counted is refused (a new
/// network still gets in), and past 300,000 every newcomer is.
#[derive(Default)]
struct Quotas {
    window: u64,
    counts: std::collections::HashMap<(u8, u128), Quota>,
    /// Searches answered in the current second, across all senders.
    second: (u64, u32),
}

/// The network an address belongs to: (kind, bits) for its home and for its wider network.
pub fn prefixes(ip: std::net::IpAddr) -> [(u8, u128); 2] {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let n = u32::from(v4) as u128;
            [(4, n), (24, n >> 8)]
        }
        std::net::IpAddr::V6(v6) => {
            let n = u128::from(v6);
            // A whole /32 counts as one network: an IPv6 /48 costs next to nothing, a /32 is what a provider gets.
            [(64, n >> 64), (32, n >> 96)]
        }
    }
}

/// Per home (IPv4 address, IPv6 /64) in 10 minutes; a whole network (IPv4 /24, IPv6 /32) gets 4 times as much.
const QUOTA_WINDOW: u64 = 600;
const QUOTA_POSTINGS: u32 = 120;
const QUOTA_KEYS: u32 = 2000;
const QUOTA_SEARCHES: u32 = 600;
/// Searches this node answers a second, from everyone together.
const SEARCHES_PER_SECOND: u32 = 300;
/// The share of the index one network may hold (1%).
const INDEX_PER_NETWORK: u32 = 1000;
/// Keys heard of but not yet checked in the DHT, at most.
const UNVERIFIED_MAX: usize = 300;
/// Keys taken from one exchange reply, at most (the rest are ignored).
const HEARD_PER_CALL: usize = 2 * SHARE;
/// Senders counted in one quota window: past the first, only newcomers from networks not counted yet; past the second, none.
const QUOTA_SENDERS: usize = 200_000;
const QUOTA_SENDERS_HARD: usize = 300_000;

/// The search index: postings by site (with when this node received each, and the network it came from), sites by word,
/// and postings by when they arrived here (the earliest leaves first when full: a time the sender cannot choose).
#[derive(Default)]
struct Index {
    postings: std::collections::HashMap<Arc<str>, (Posting, u64, (u8, u128))>,
    words: std::collections::HashMap<Box<str>, std::collections::HashSet<Arc<str>>>,
    by_age: std::collections::BTreeSet<(u64, Arc<str>)>,
    per_network: std::collections::HashMap<(u8, u128), u32>,
    /// The size of every posting held (its JSON), together: kept under INDEX_BYTES.
    bytes: usize,
}

/// The size a posting counts for in the index: its JSON.
fn posting_size(p: &Posting) -> usize {
    serde_json::to_vec(p).map(|v| v.len()).unwrap_or(4096)
}

impl Index {
    fn remove(&mut self, site: &str) {
        if let Some((k, (old, received, from))) = self.postings.remove_entry(site) {
            self.bytes = self.bytes.saturating_sub(posting_size(&old));
            for w in &old.words {
                if let Some(set) = self.words.get_mut(w.as_str()) {
                    set.remove(site);
                    if set.is_empty() {
                        self.words.remove(w.as_str());
                    }
                }
            }
            self.by_age.remove(&(received, k));
            if let Some(n) = self.per_network.get_mut(&from) {
                *n -= 1;
                if *n == 0 {
                    self.per_network.remove(&from);
                }
            }
        }
    }
}

/// How many postings one node holds at most (the oldest go first), and how long one lasts unless posted again.
const INDEX_MAX: usize = 100_000;
/// And at most this many bytes of postings (their JSON) in all, about 64 MB.
const INDEX_BYTES: usize = 64 * 1024 * 1024;
const INDEX_LIFE: u64 = 3 * 3600;
/// A posting's work: its hash must start with this many zero bits (about a second of one core, once per change of the
/// site's content). Testing only: 0 (grove-node run --test-open).
pub static WORK_BITS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(20);
/// A second work, memory-hard (Argon2id, 1 MiB, one pass: about 2 ms a try on a normal computer, and graphics cards gain
/// little because each try needs its own megabyte): a posting's Argon2 hash must start with this many zero bits (about half a
/// second for an owner, once an hour; checking is about half a millisecond). Only checked for postings that passed every cheap check, on at most 2 threads.
pub static MEMORY_BITS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(11);
/// The threads that may check memory-hard work at once (serving never waits for them).
pub static MEMORY_SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> = std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
/// Testing only: no quotas (grove-node run --test-open).
pub static OPEN: AtomicBool = AtomicBool::new(false);

/// One site in the search index: its words and what a result shows, signed by the site's own key (so no node can make up or
/// change a result; it can only leave one out, and the others still have it).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Posting {
    pub site: String,
    pub title: String,
    pub desc: String,
    pub tags: Vec<crate::store::Tag>,
    pub words: Vec<String>,
    pub at: u64,
    /// The work's answer (see WORK_BITS).
    #[serde(default)]
    pub nonce: u64,
    /// The memory-hard work's answer (see MEMORY_BITS).
    #[serde(default)]
    pub nonce2: u64,
    #[serde(default)]
    pub sig: String,
}

impl Posting {
    fn message(&self) -> Vec<u8> {
        let mut p = self.clone();
        p.sig.clear();
        let mut m = crate::net::tag("posting");
        m.extend(serde_json::to_vec(&p).unwrap_or_default());
        m
    }

    pub fn sign(mut self, secret: &[u8; 32]) -> Self {
        use ed25519_dalek::Signer;
        let sig = ed25519_dalek::SigningKey::from_bytes(secret).sign(&self.message());
        self.sig = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        self
    }

    /// The hash the work is done on: the site and its content (not the time), so it is done once per change.
    fn work(&self, nonce: u64) -> u32 {
        use sha2::{Digest, Sha256};
        // The hour of `at` is part of it: a solved posting cannot be stamped with new times for ever.
        let content = serde_json::to_vec(&(&self.site, &self.title, &self.desc, &self.tags, &self.words, self.at / 3600)).unwrap_or_default();
        let base = Sha256::digest(&content);
        let mut h = Sha256::new();
        h.update(crate::net::tag("work"));
        h.update(base);
        h.update(nonce.to_le_bytes());
        let d = h.finalize();
        let mut zeros = 0;
        for b in d.iter() {
            if *b == 0 {
                zeros += 8;
            } else {
                zeros += b.leading_zeros();
                break;
            }
        }
        zeros
    }

    /// Finds the nonce for the work (`bits` zero bits); slow on purpose.
    pub fn solve(&self, bits: u32) -> u64 {
        (0u64..).find(|n| self.work(*n) >= bits).unwrap_or(0)
    }

    /// The memory-hard work: Argon2id (1 MiB, 1 pass) of the same content, its hour and `nonce2`; its leading zero bits.
    fn memory_work(&self, nonce2: u64) -> u32 {
        use sha2::{Digest, Sha256};
        let content = serde_json::to_vec(&(&self.site, &self.title, &self.desc, &self.tags, &self.words, self.at / 3600)).unwrap_or_default();
        let mut input = Sha256::digest(&content).to_vec();
        input.extend(nonce2.to_le_bytes());
        let params = argon2::Params::new(1024, 1, 1, Some(32)).unwrap();
        let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = [0u8; 32];
        if a.hash_password_into(&input, &crate::net::tag("memory work"), &mut out).is_err() {
            return 0;
        }
        let mut zeros = 0;
        for b in out {
            if b == 0 {
                zeros += 8;
            } else {
                zeros += b.leading_zeros();
                break;
            }
        }
        zeros
    }

    /// Finds nonce2 for the memory-hard work (about half a second); run off the node's main threads.
    pub fn solve_memory(&self, bits: u32) -> u64 {
        (0u64..).find(|n| self.memory_work(*n) >= bits).unwrap_or(0)
    }

    /// The memory-hard check, for a posting to be kept in the index (results read from others need only `valid`).
    pub fn memory_ok(&self) -> bool {
        let bits = MEMORY_BITS.load(Ordering::Relaxed);
        bits == 0 || self.memory_work(self.nonce2) >= bits
    }

    /// Everything a node checks before keeping a posting: the site key written its one way, the words as words_of makes
    /// them, tags that pass check_tags, its size, its age, its work and its signature.
    pub fn valid(&self) -> bool {
        let Some(key) = crate::keys::decode_id(&self.site) else { return false };
        if crate::keys::encode_id(&key) != self.site {
            return false;
        }
        let words_ok = self.words.len() <= 64 && self.words.iter().enumerate().all(|(i, w)| {
            let n = w.chars().count();
            (2..=32).contains(&n) && w.chars().all(char::is_alphanumeric) && *w == w.to_lowercase() && !self.words[..i].contains(w)
        });
        if !words_ok || self.tags.len() > crate::store::MAX_TAGS || self.title.len() > 600 || self.desc.len() > 1400
            || crate::store::check_tags(self.tags.clone()).ok().as_ref() != Some(&self.tags) {
            return false;
        }
        if serde_json::to_vec(self).map(|v| v.len()).unwrap_or(usize::MAX) > 4096 {
            return false;
        }
        if self.work(self.nonce) < WORK_BITS.load(Ordering::Relaxed) {
            return false;
        }
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&key) else { return false };
        let bytes: Vec<u8> = (0..self.sig.len() / 2).filter_map(|i| u8::from_str_radix(self.sig.get(2 * i..2 * i + 2)?, 16).ok()).collect();
        let Ok(sig) = ed25519_dalek::Signature::from_slice(&bytes) else { return false };
        let now = crate::status::now();
        self.at <= now + 60 && now.saturating_sub(self.at) < INDEX_LIFE
            && self.title.chars().count() <= 130 && self.desc.chars().count() <= 310 && self.tags.len() <= crate::store::MAX_TAGS
            && vk.verify_strict(&self.message(), &sig).is_ok()
    }
}

/// The words a site is found by: from its title, description, tags and keywords, in lowercase, at most 64.
pub fn words_of(texts: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in texts {
        for w in t.to_lowercase().split(|c: char| !c.is_alphanumeric()) {
            if w.chars().count() >= 2 && w.chars().count() <= 32 && !out.iter().any(|o| o == w) {
                out.push(w.to_string());
                if out.len() == 64 {
                    return out;
                }
            }
        }
    }
    out
}

/// The nodes holding a word at one place: up to 8, at most one per IPv4 /16 (or IPv6 /32), picked by how close the hash
/// of their IP address (not port: ports cost nothing to choose) is to the word's hash. Owners and searchers pick the same
/// ones; an attacker needs addresses in many networks to stand in for them all.
pub fn pick_holders(word: &str, peers: &[std::net::SocketAddrV4]) -> Vec<std::net::SocketAddrV4> {
    use sha2::{Digest, Sha256};
    let w = crate::explore::word_hash(word);
    let mut ranked: Vec<([u8; 32], std::net::SocketAddrV4)> = peers.iter().filter(|p| crate::reach::is_global((*p.ip()).into())).map(|p| {
        let h: [u8; 32] = Sha256::digest(p.ip().octets()).into();
        let mut d = [0u8; 32];
        for i in 0..32 {
            d[i] = h[i] ^ w[i];
        }
        (d, *p)
    }).collect();
    ranked.sort();
    let mut out: Vec<std::net::SocketAddrV4> = Vec::new();
    for (_, p) in ranked {
        let o = p.ip().octets();
        if !out.iter().any(|x| x.ip().octets()[..2] == o[..2]) || crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) && !out.contains(&p) {
            out.push(p);
            if out.len() == 8 {
                break;
            }
        }
    }
    out
}

pub fn word_hash(w: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(w.as_bytes()).into()
}

#[derive(Serialize, Deserialize, Default)]
pub struct Query {
    pub q: Vec<String>,
}

impl std::fmt::Debug for Explore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Explore")
    }
}

#[derive(Serialize, Deserialize, Default)]
pub struct Exchange {
    /// The sender's own sites.
    #[serde(default)]
    pub sites: Vec<String>,
    /// Other sites the sender knows.
    #[serde(default)]
    pub known: Vec<String>,
    /// The UDP port of the sender's own part of the DHT, so Grove nodes can start the DHT from each other alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dht: Option<u16>,
    /// The network (net.rs name): a node of another network is not listened to.
    #[serde(default)]
    pub net: String,
}

impl Explore {
    pub fn new(home: PathBuf, status: Arc<crate::status::Status>) -> Self {
        let saved: Vec<Entry> = std::fs::read(home.join("explore.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let entries = saved.into_iter().filter(|e| !e.own).map(|e| (e.id.clone(), e)).collect();
        Explore {
            home, entries: Mutex::new(entries), live: AtomicBool::new(true), wake: tokio::sync::Notify::new(),
            round: tokio::sync::Mutex::new(()), checked_at: AtomicU64::new(0), status,
            index: Mutex::new(Index::default()), posted: Mutex::new(Default::default()),
            dht_port: std::sync::atomic::AtomicU16::new(0), grove_nodes: Mutex::new(Vec::new()), relays: Mutex::new(Vec::new()),
            quotas: Mutex::new(Default::default()), last_wake: AtomicU64::new(0), salt: crate::store::random32(),
            exchange_cache: Mutex::new(None),
        }
    }

    fn save(&self) {
        let list: Vec<Entry> = self.entries.lock().unwrap().values().filter(|e| e.found && !e.own).cloned().collect();
        if let Ok(b) = serde_json::to_vec(&list) {
            let tmp = self.home.join("explore.json.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(tmp, self.home.join("explore.json"));
            }
        }
    }

    /// Changes entries; the closure says whether anything the window shows really changed (then the window is woken). Nothing
    /// is compared or copied while the list is locked.
    pub fn edit<T>(&self, f: impl FnOnce(&mut BTreeMap<String, Entry>) -> (T, bool)) -> T {
        let (out, changed) = f(&mut self.entries.lock().unwrap());
        if changed {
            self.status.bump();
        }
        out
    }

    /// Changes entries and always wakes the window (the window reads the list again once, however many changes came).
    /// Prefer `edit`, which wakes it only when something changed.
    pub fn change<T>(&self, f: impl FnOnce(&mut BTreeMap<String, Entry>) -> T) -> T {
        self.edit(|e| (f(e), true))
    }

    /// This computer's own sites, (id, off), straight from its list: shown at once, gone at once when removed. `reread`: their
    /// front pages are read again in the next round (the owner changed them).
    pub fn set_own(&self, own: &[(String, bool, Vec<crate::store::Tag>)], reread: bool) {
        let now = crate::status::now();
        self.edit(|e| {
            let before = e.len();
            e.retain(|id, x| !x.own || own.iter().any(|o| &o.0 == id));
            let mut changed = e.len() != before;
            for (id, off, tags) in own {
                let x = e.entry(id.clone()).or_insert_with(|| Entry { id: id.clone(), first_seen: now, ..Default::default() });
                changed |= !x.own || !x.found || x.active == *off || x.tags != *tags;
                x.own = true;
                x.found = true;
                x.active = !off;
                x.tags = tags.clone();
                x.misses = 0;
                x.checked_at = now;
                if reread {
                    x.meta_at = 0;
                }
            }
            ((), changed)
        });
    }

    /// Keys heard of from another node (`peer`, when known): kept until checked in the DHT (at most UNVERIFIED_MAX waiting at
    /// once, and at most HEARD_PER_CALL taken from one reply). Each entry remembers the network that told of it, and one network
    /// fills at most NET_SHARE of the list. Too many waiting: the key heard of longest ago goes. The list full: a random one of
    /// the EVICT_FROM least recently heard entries goes (checked or not), never one of this computer's own, so one network can
    /// never fill the list for good.
    pub fn heard_from(&self, ids: impl IntoIterator<Item = String>, peer: Option<std::net::IpAddr>) -> usize {
        let now = crate::status::now();
        let from = peer.map(source_net).unwrap_or_default();
        let mut e = self.entries.lock().unwrap();
        // The keys waiting, oldest first: gathered once per call, not looked for again for every key.
        let mut waiting: std::collections::BTreeSet<(u64, String)> =
            e.values().filter(|x| !x.found && !x.own).map(|x| (x.first_seen, x.id.clone())).collect();
        // How many entries the offering network already has (once per call).
        let mut held = if from.is_empty() { 0 } else { e.values().filter(|x| x.from == from && !x.own).count() };
        // The others' entries, least recently heard first: gathered once per call, and only when the list is full.
        let mut stale: Option<Vec<(u64, String)>> = None;
        let mut pick = crate::store::random32().into_iter().cycle();
        let mut added = 0;
        for id in ids.into_iter().take(HEARD_PER_CALL) {
            let Some(k) = crate::keys::key_from(&id) else { continue };
            let id = crate::keys::encode_id(&k);
            if let Some(x) = e.get_mut(&id) {
                x.heard_at = now;
                continue;
            }
            if !from.is_empty() && held >= NET_SHARE {
                continue;
            }
            // Too many waiting: the key heard of longest ago goes (a flood cannot keep real new keys out for long).
            if waiting.len() >= UNVERIFIED_MAX {
                let Some(old) = waiting.pop_first() else { break };
                if let Some(x) = e.remove(&old.1) {
                    held -= (!from.is_empty() && x.from == from) as usize;
                }
            }
            // The list full: a random one of the least recently heard others' entries goes.
            if e.len() >= MAX {
                let list = stale.get_or_insert_with(|| {
                    let mut v: Vec<(u64, String)> = e.values().filter(|x| !x.own).map(|x| (x.heard_at.max(x.first_seen), x.id.clone())).collect();
                    v.sort();
                    v
                });
                // Entries already gone (pushed out as waiting) are passed over.
                while list.first().is_some_and(|(_, id)| !e.contains_key(id)) {
                    list.remove(0);
                }
                if list.is_empty() {
                    break;
                }
                let i = pick.next().unwrap_or(0) as usize % list.len().min(EVICT_FROM);
                let (_, gone) = list.remove(i);
                if let Some(x) = e.remove(&gone) {
                    waiting.remove(&(x.first_seen, gone));
                    held -= (!from.is_empty() && x.from == from) as usize;
                }
            }
            if e.len() >= MAX {
                break;
            }
            waiting.insert((now, id.clone()));
            e.insert(id.clone(), Entry { id, first_seen: now, heard_at: now, from: from.clone(), ..Default::default() });
            held += 1;
            added += 1;
        }
        added
    }

    /// Which others' records to check this round: keys not yet checked (at most `fresh`), then the longest unchecked, up to
    /// `total` in all.
    pub fn due_checks(&self, fresh: usize, total: usize) -> Vec<String> {
        let e = self.entries.lock().unwrap();
        let mut waiting: Vec<&Entry> = e.values().filter(|x| !x.own && !x.found).collect();
        // Newest first: a flood heard earlier does not delay keys heard since.
        waiting.sort_by_key(|x| std::cmp::Reverse(x.first_seen));
        let mut out: Vec<String> = waiting.into_iter().take(fresh).map(|x| x.id.clone()).collect();
        let mut seen: Vec<&Entry> = e.values().filter(|x| !x.own && x.found).collect();
        seen.sort_by_key(|x| x.checked_at);
        out.extend(seen.into_iter().take(total.saturating_sub(out.len())).map(|x| x.id.clone()));
        out
    }

    /// What this node tells others: its own sites and up to SHARE others it has seen in the DHT.
    pub fn exchange(&self) -> Exchange {
        let e = self.entries.lock().unwrap();
        let port = self.dht_port.load(Ordering::Relaxed);
        Exchange {
            sites: e.values().filter(|x| x.own && x.active).map(|x| x.id.clone()).collect(),
            known: e.values().filter(|x| !x.own && x.found && !x.searched).take(SHARE).map(|x| x.id.clone()).collect(),
            dht: (port != 0).then_some(port),
            net: crate::net::name(),
        }
    }

    /// `exchange()` as JSON, made again at most once every 10 seconds (many askers cost one copy of the list).
    pub fn exchange_bytes(&self) -> Vec<u8> {
        let mut c = self.exchange_cache.lock().unwrap();
        if let Some((at, b)) = c.as_ref() {
            if at.elapsed() < std::time::Duration::from_secs(10) {
                return b.clone();
            }
        }
        let b = serde_json::to_vec(&self.exchange()).unwrap_or_default();
        *c = Some((std::time::Instant::now(), b.clone()));
        b
    }

    /// A Grove's DHT address, heard from that node itself (its IPv4 and the port it says): kept, newest last, 500 at most.
    pub fn heard_grove_node(&self, ip: std::net::IpAddr, port: Option<u16>) {
        let (Some(port), std::net::IpAddr::V4(v4)) = (port, ip.to_canonical()) else { return };
        if port == 0 || !crate::reach::is_global(v4.into()) {
            return;
        }
        let a = std::net::SocketAddrV4::new(v4, port);
        let mut d = self.grove_nodes.lock().unwrap();
        // One entry per address (one computer cannot fill the list with many ports), and at most 2 per /24 (the older goes).
        d.retain(|x| x.ip() != a.ip());
        let net = |x: &std::net::SocketAddrV4| u32::from(*x.ip()) >> 8;
        while d.iter().filter(|x| net(x) == net(&a)).count() >= 2 {
            let Some(i) = d.iter().position(|x| net(x) == net(&a)) else { break };
            d.remove(i);
        }
        d.push(a);
        let n = d.len();
        if n > 500 {
            d.drain(..n - 500);
        }
    }

    pub fn set_relays(&self, r: Vec<std::net::SocketAddrV4>) {
        if !r.is_empty() {
            *self.relays.lock().unwrap() = r;
        }
    }

    /// The relays known now, in a random order.
    pub fn relays(&self) -> Vec<std::net::SocketAddrV4> {
        let mut r = self.relays.lock().unwrap().clone();
        let salt = crate::store::random32();
        r.sort_by_key(|a| { use sha2::{Digest, Sha256}; let h: [u8; 32] = Sha256::new().chain_update(salt).chain_update(a.to_string()).finalize().into(); h });
        r
    }

    /// The Grove nodes' DHT addresses known now.
    pub fn grove_nodes(&self) -> Vec<std::net::SocketAddrV4> {
        self.grove_nodes.lock().unwrap().clone()
    }

    /// The list for the window: every site with a record, on ones first, then by title.
    pub fn list(&self) -> Vec<Entry> {
        let mut all: Vec<Entry> = self.entries.lock().unwrap().values().filter(|e| e.found).cloned().collect();
        all.sort_by(|a, b| b.active.cmp(&a.active).then_with(|| {
            let (ta, tb) = (a.title.to_lowercase(), b.title.to_lowercase());
            (ta.is_empty(), ta, &a.id).cmp(&(tb.is_empty(), tb, &b.id))
        }));
        all
    }

    /// Whether `ip` may still send `n` more of something (postings, keys or searches) in this 10-minute window, both as a home
    /// (IPv4 address, IPv6 /64) and as a network (IPv4 /24, IPv6 /48, 4 times as much); counts them. Searches also share
    /// SEARCHES_PER_SECOND among everyone.
    pub fn allow(&self, ip: std::net::IpAddr, what: &str, n: u32) -> bool {
        if OPEN.load(Ordering::Relaxed) {
            return true;
        }
        let now = crate::status::now();
        let mut q = self.quotas.lock().unwrap();
        if now / QUOTA_WINDOW != q.window {
            q.window = now / QUOTA_WINDOW;
            q.counts.clear();
        }
        let keys = prefixes(ip);
        let max = match what {
            "postings" => QUOTA_POSTINGS,
            "keys" => QUOTA_KEYS,
            _ => QUOTA_SEARCHES,
        };
        let used = |e: Option<&Quota>| -> u32 {
            e.map(|e| match what { "postings" => e.postings, "keys" => e.keys, _ => e.searches }).unwrap_or(0)
        };
        // Checked first, counted only if allowed (a refused request uses up nothing, not even an entry in the table).
        for (i, k) in keys.iter().enumerate() {
            let limit = if i == 0 { max } else { max * 4 };
            if used(q.counts.get(k)) + n > limit {
                return false;
            }
        }
        // A full table: a newcomer from a network already counted is refused (the network has a place, and one network
        // cannot fill the table with homes); one from a new network still gets in, up to a hard limit.
        let full = q.counts.len();
        if !q.counts.contains_key(&keys[0]) && (full >= QUOTA_SENDERS_HARD || full >= QUOTA_SENDERS && q.counts.contains_key(&keys[1])) {
            return false;
        }
        if what == "searches" {
            if q.second.0 != now {
                q.second = (now, 0);
            }
            if q.second.1 >= SEARCHES_PER_SECOND {
                return false;
            }
            q.second.1 += 1;
        }
        for k in keys {
            let e = q.counts.entry(k).or_default();
            match what {
                "postings" => e.postings += n,
                "keys" => e.keys += n,
                _ => e.searches += n,
            }
        }
        true
    }

    /// Another node told of new sites: a round soon, but at most one woken this way a minute.
    pub fn wake_from_peer(&self) {
        let now = crate::status::now();
        if now.saturating_sub(self.last_wake.load(Ordering::Relaxed)) >= 60 {
            self.last_wake.store(now, Ordering::Relaxed);
            self.wake.notify_one();
        }
    }

    /// Whether this node already holds the same or a newer posting of that site (then nothing more is checked).
    pub fn has_posting(&self, site: &str, at: u64) -> bool {
        self.index.lock().unwrap().postings.get(site).is_some_and(|(p, _, _)| p.at >= at)
    }

    /// Keeps a posting (checked first) that came from `from`: only a newer one replaces a site's posting (no rollback to an
    /// old title), one network may hold at most 1% of the index, and when full the posting that arrived here earliest goes.
    pub fn keep_posting(&self, p: Posting, from: std::net::IpAddr) -> bool {
        if !p.valid() {
            return false;
        }
        let net = prefixes(from)[1];
        let now = crate::status::now();
        let mut ix = self.index.lock().unwrap();
        if let Some((old, _, _)) = ix.postings.get(p.site.as_str()) {
            if old.at >= p.at {
                return false;
            }
        }
        // The network's share is checked before the old posting goes: a refused posting leaves the one held as it was. A
        // posting replacing one from the same network does not count twice.
        let replaces_own = ix.postings.get(p.site.as_str()).is_some_and(|(_, _, f)| *f == net);
        let held = ix.per_network.get(&net).copied().unwrap_or(0) - replaces_own as u32;
        if !OPEN.load(Ordering::Relaxed) && held >= INDEX_PER_NETWORK {
            return false;
        }
        ix.remove(&p.site);
        let size = posting_size(&p);
        while ix.postings.len() >= INDEX_MAX || ix.bytes + size > INDEX_BYTES {
            let Some((_, oldest)) = ix.by_age.iter().next().cloned() else { break };
            ix.remove(&oldest);
        }
        ix.bytes += size;
        let site: Arc<str> = Arc::from(p.site.as_str());
        for w in &p.words {
            ix.words.entry(Box::from(w.as_str())).or_default().insert(site.clone());
        }
        ix.by_age.insert((now, site.clone()));
        *ix.per_network.entry(net).or_default() += 1;
        ix.postings.insert(site, (p, now, net));
        true
    }

    /// Removes a site's posting from the index held here (its owner made it unlisted); whether there was one.
    pub fn remove_posting(&self, site: &str) -> bool {
        let mut ix = self.index.lock().unwrap();
        let had = ix.postings.contains_key(site);
        ix.remove(site);
        had
    }

    /// Postings with every word of the query, at most 50: from the rarest word, at most 500 candidates in an order nobody
    /// outside can predict, ranked by this node's secret (so nobody can make their keys come first), copying only those 50.
    pub fn search_here(&self, q: &[String]) -> Vec<Posting> {
        use sha2::{Digest, Sha256};
        let now = crate::status::now();
        let ix = self.index.lock().unwrap();
        let sets: Option<Vec<&std::collections::HashSet<Arc<str>>>> = q.iter().map(|w| ix.words.get(w.as_str())).collect();
        let Some(mut sets) = sets else { return vec![] };
        if sets.is_empty() {
            return vec![];
        }
        sets.sort_by_key(|s| s.len());
        let mut ranked: Vec<([u8; 32], &Arc<str>)> = sets[0].iter()
            .filter(|site| sets[1..].iter().all(|s| s.contains(*site)))
            .filter(|site| ix.postings.get(*site).is_some_and(|(p, _, _)| now.saturating_sub(p.at) < INDEX_LIFE))
            .take(500)
            .map(|site| {
                let mut h = Sha256::new();
                h.update(self.salt);
                h.update(q.join(" ").as_bytes());
                h.update(site.as_bytes());
                (h.finalize().into(), site)
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0));
        ranked.into_iter().take(50).filter_map(|(_, site)| ix.postings.get(site).map(|x| x.0.clone())).collect()
    }

    /// Adds network results to the list (each is checked in the DHT in the next round).
    pub fn add_results(&self, found: &[Posting]) {
        let now = crate::status::now();
        self.edit(|e| {
            let mut changed = false;
            for p in found {
                if e.len() >= MAX && !e.contains_key(&p.site) {
                    break;
                }
                let x = e.entry(p.site.clone()).or_insert_with(|| Entry { id: p.site.clone(), first_seen: now, found: true, active: true, searched: true, ..Default::default() });
                let before = x.clone();
                if x.meta_at == 0 {
                    x.title = p.title.clone();
                    x.desc = p.desc.clone();
                }
                if x.tags.is_empty() {
                    x.tags = p.tags.clone();
                }
                x.title_cut |= p.title.ends_with('…');
                x.desc_cut |= p.desc.ends_with('…');
                changed |= *x != before;
            }
            ((), changed)
        });
    }

    /// A search result whose record is gone (or not found): out of the list, unless it is one of this computer's own.
    pub fn drop_result(&self, id: &str) {
        self.edit(|e| {
            // Only an entry the window shows (found) changes what it shows.
            match e.get(id) {
                Some(x) if !x.own && x.checked_at == 0 => ((), e.remove(id).is_some_and(|x| x.found)),
                _ => ((), false),
            }
        });
    }

    /// Fills in what a DHT check found for a result of a network search (its tags come from their own signed item, see
    /// `set_tags`).
    pub fn mark(&self, id: &str, record: &crate::records::Record) {
        let now = crate::status::now();
        self.edit(|e| {
            let Some(x) = e.get_mut(id) else { return ((), false) };
            let active = !record.off && !record.addrs.is_empty();
            let changed = !x.found || x.active != active;
            x.found = true;
            x.active = active;
            x.checked_at = now;
            x.misses = 0;
            ((), changed)
        });
    }

    /// A site's tags read from the network: kept only if they pass check_tags (as check_tags makes them).
    pub fn set_tags(&self, id: &str, tags: Vec<crate::store::Tag>) {
        let Ok(tags) = crate::store::check_tags(tags) else { return };
        self.edit(|e| match e.get_mut(id) {
            Some(x) if x.tags != tags => {
                x.tags = tags;
                ((), x.found)
            }
            _ => ((), false),
        });
    }

    pub fn finished(&self) {
        self.checked_at.store(crate::status::now(), Ordering::Relaxed);
        self.save();
        self.status.bump();
    }

    /// Saves a picture of a site (its icon or og:image) in explore/, or removes the old one; the file's path.
    pub fn keep_image(&self, id: &str, what: &str, bytes: Option<&[u8]>) -> String {
        let dir = self.home.join("explore");
        let _ = std::fs::create_dir_all(&dir);
        let prefix = format!("{id}.{what}.");
        // At most 300 MB of pictures in all; past that, new ones are not kept.
        let used: u64 = std::fs::read_dir(&dir).map(|rd| rd.flatten().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0);
        if used > 300 * 1024 * 1024 && bytes.is_some() {
            // Full: the picture kept before stays.
            return std::fs::read_dir(&dir).ok().and_then(|rd| rd.flatten().map(|f| f.path())
                .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&prefix))))
                .map(|p| p.display().to_string()).unwrap_or_default();
        }
        let ext = bytes.and_then(image_kind);
        // A new picture gets a new name, so the window never shows the old one from its memory.
        let short: String = bytes.map(|b| { use sha2::{Digest, Sha256}; Sha256::digest(b)[..4].iter().map(|x| format!("{x:02x}")).collect() }).unwrap_or_default();
        let name = ext.map(|x| format!("{prefix}{short}.{x}"));
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for f in rd.flatten() {
                let n = f.file_name().to_string_lossy().to_string();
                if n.starts_with(&prefix) && Some(&n) != name.as_ref() {
                    let _ = std::fs::remove_file(f.path());
                }
            }
        }
        match (name, bytes) {
            (Some(n), Some(b)) => {
                let path = dir.join(n);
                if std::fs::read(&path).ok().as_deref() != Some(b) {
                    let _ = std::fs::write(&path, b);
                }
                path.display().to_string()
            }
            _ => String::new(),
        }
    }

    pub fn forget_images(&self, id: &str) {
        self.keep_image(id, "icon", None);
        self.keep_image(id, "og", None);
    }
}

/// Another node asks (POST /_grove/explore with its Exchange): add what it knows, answer with what this node knows.
pub async fn answer(explore: Arc<Explore>, req: Request<hyper::body::Incoming>, peer: std::net::IpAddr) -> Result<Response<Body>, hyper::Error> {
    use http_body_util::BodyExt;
    let path = req.uri().path().to_string();
    let reply = |v: Vec<u8>| Response::builder().header("content-type", "application/json")
        .body(boxed(http_body_util::Full::new(bytes::Bytes::from(v)))).unwrap();
    // The search index: a site's posting to keep, and searches.
    if path == "/_grove/index" || path == "/_grove/search" {
        // A body that trickles in is cut off after 10 seconds.
        let Ok(Ok(b)) = tokio::time::timeout(std::time::Duration::from_secs(10), http_body_util::Limited::new(req.into_body(), 64 * 1024).collect()).await else {
            return Ok(text(StatusCode::BAD_REQUEST, "Too large or too slow."));
        };
        let b = b.to_bytes();
        if path == "/_grove/index" {
            if !explore.allow(peer, "postings", 1) {
                return Ok(text(StatusCode::TOO_MANY_REQUESTS, "Too many."));
            }
            // Every cheap check first; then the memory-hard one on one of 2 slots (busy: try later), off the serving threads.
            let ok = match serde_json::from_slice::<Posting>(&b) {
                Ok(p) if explore.has_posting(&p.site, p.at) => false,
                Ok(p) if p.valid() => match tokio::time::timeout(std::time::Duration::from_secs(2), MEMORY_SLOTS.clone().acquire_owned()).await {
                    Ok(Ok(slot)) => {
                        let ex = explore.clone();
                        tokio::task::spawn_blocking(move || { let _slot = slot; p.memory_ok() && ex.keep_posting(p, peer) }).await.unwrap_or(false)
                    }
                    _ => return Ok(text(StatusCode::SERVICE_UNAVAILABLE, "Busy; try again soon.")),
                },
                _ => false,
            };
            return Ok(reply(serde_json::to_vec(&serde_json::json!({"kept": ok})).unwrap_or_default()));
        }
        if !explore.allow(peer, "searches", 1) {
            return Ok(text(StatusCode::TOO_MANY_REQUESTS, "Too many."));
        }
        let q: Query = serde_json::from_slice(&b).unwrap_or_default();
        let q: Vec<String> = q.q.into_iter().take(8).collect();
        return Ok(reply(serde_json::to_vec(&explore.search_here(&q)).unwrap_or_default()));
    }
    if path != "/_grove/explore" {
        return Ok(text(StatusCode::NOT_FOUND, "Not found."));
    }
    // Only a node that tells its own (a POST with an Exchange of this network) hears this one's.
    let mut told = false;
    if req.method() == hyper::Method::POST {
        if let Ok(Ok(b)) = tokio::time::timeout(std::time::Duration::from_secs(10), http_body_util::Limited::new(req.into_body(), 256 * 1024).collect()).await {
            if let Some(x) = serde_json::from_slice::<Exchange>(&b.to_bytes()).ok().filter(|x| x.net == crate::net::name()) {
                told = true;
                explore.heard_grove_node(peer, x.dht);
                let offered: Vec<String> = x.sites.into_iter().chain(x.known).take(2 * SHARE).collect();
                if explore.allow(peer, "keys", offered.len() as u32) && explore.heard_from(offered, Some(peer)) > 0 {
                    explore.wake_from_peer();
                }
            }
        }
    }
    // Each answer is charged to the asker like a search, and the answer itself is made at most once every 10 seconds.
    if told && !explore.allow(peer, "searches", 1) {
        return Ok(text(StatusCode::TOO_MANY_REQUESTS, "Too many."));
    }
    let body = if told { explore.exchange_bytes() } else { b"{}".to_vec() };
    Ok(Response::builder()
        .header("content-type", "application/json")
        .body(boxed(http_body_util::Full::new(bytes::Bytes::from(body))))
        .unwrap())
}

/// Accepts any certificate (with a valid handshake signature): what a node says is never trusted, every key is checked in
/// the DHT afterwards.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime)
        -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The client side of every connection between nodes: TLS 1.3 only (the server's certificate travels encrypted) and no
/// name in the first message (SNI), so an observer sees a TLS connection to an address and nothing more. Who answers is
/// proven inside it: for a site, by the owner's signature over this connection's own secret (serve.rs proof); for Explore,
/// nothing needs proving (every key heard is checked in the DHT).
pub fn hidden_client() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13]).expect("TLS 1.3")
        .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert(provider))).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// A connection to another node's "explore" name, for several requests in a row.
pub async fn connect(addr: std::net::SocketAddr) -> Option<hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>> {
    let config = hidden_client();
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::IpAddress(addr.ip().into()), tcp).await.ok()?;
    let (sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.ok()?;
    tokio::spawn(conn);
    Some(sender)
}

/// POSTs JSON to another node's "explore" name and reads its JSON answer (up to 256 KB, 6 seconds).
pub async fn post_to(addr: std::net::SocketAddr, path: &str, body: Vec<u8>) -> Option<bytes::Bytes> {
    use http_body_util::BodyExt;
    let work = async {
        let config = hidden_client();
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::IpAddress(addr.ip().into()), tcp).await.ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.ok()?;
        tokio::spawn(conn);
        let req = Request::post(path).header("host", format!("{NAME}.dec"))
            .header("content-type", "application/json").body(http_body_util::Full::new(bytes::Bytes::from(body))).ok()?;
        let res = sender.send_request(req).await.ok()?;
        Some(http_body_util::Limited::new(res.into_body(), 256 * 1024).collect().await.ok()?.to_bytes())
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), work).await.ok().flatten()
}

/// Tells the node at `addr` what this node knows, and returns what it knows.
pub async fn ask(addr: std::net::SocketAddr, mine: &Exchange) -> Option<Exchange> {
    use http_body_util::BodyExt;
    let work = async {
        let config = hidden_client();
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::IpAddress(addr.ip().into()), tcp).await.ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.ok()?;
        tokio::spawn(conn);
        let body = serde_json::to_vec(mine).ok()?;
        let req = Request::post("/_grove/explore").header("host", format!("{NAME}.dec"))
            .header("content-type", "application/json").body(http_body_util::Full::new(bytes::Bytes::from(body))).ok()?;
        let res = sender.send_request(req).await.ok()?;
        let b = http_body_util::Limited::new(res.into_body(), 256 * 1024).collect().await.ok()?.to_bytes();
        serde_json::from_slice::<Exchange>(&b).ok().filter(|x| x.net == crate::net::name())
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), work).await.ok().flatten()
}

/* ---- a site's front page: title, description, picture, icon ---- */

#[derive(Default, Debug, PartialEq)]
pub struct Meta {
    pub title: String,
    pub desc: String,
    pub og: String,
    pub icon: String,
    pub keywords: String,
    pub title_cut: bool,
    pub desc_cut: bool,
}

fn entities(s: &str) -> String {
    let s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'")
        .replace("&apos;", "'").replace("&nbsp;", " ").replace("&amp;", "&");
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cut(s: String, n: usize) -> String {
    if s.chars().count() <= n { s } else { s.chars().take(n).collect::<String>().trim_end().to_string() + "…" }
}

/// The attributes of one tag (<meta name="x" content="y">), names in lowercase.
fn attrs(tag: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let b = tag.as_bytes();
    let mut i = tag.find(|c: char| c.is_whitespace()).unwrap_or(tag.len());
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        let name = tag[start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let s = i + 1;
                i = s;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = tag[s..i.min(b.len())].to_string();
                i += 1;
            } else {
                let s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = tag[s..i].to_string();
            }
        }
        if !name.is_empty() {
            out.entry(name).or_insert(value);
        }
    }
    out
}

/// Every <tag ...> of one kind (meta, link) in the page's head.
fn tags<'a>(html: &'a str, lower: &str, kind: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let open = format!("<{kind}");
    let mut from = 0;
    while let Some(at) = lower[from..].find(&open) {
        let s = from + at;
        let after = lower.as_bytes().get(s + open.len()).copied().unwrap_or(b'>');
        let Some(end) = lower[s..].find('>') else { break };
        if after.is_ascii_whitespace() || after == b'/' || after == b'>' {
            out.push(&html[s + 1..s + end]);
        }
        from = s + end;
    }
    out
}

pub fn parse(html: &str) -> Meta {
    // Only the head matters, and it is where it is in nearly every page.
    // At most the first 200 KB (where every real page's head is).
    let mut cap = html.len().min(200_000);
    while !html.is_char_boundary(cap) {
        cap -= 1;
    }
    let html = &html[..cap];
    let head = match html.to_ascii_lowercase().find("<body") { Some(at) => &html[..at], None => html };
    let head = if head.len() == html.len() && html.len() > 200_000 {
        let mut n = 200_000;
        while !html.is_char_boundary(n) { n -= 1; }
        &html[..n]
    } else { head };
    let lower = head.to_ascii_lowercase();
    let mut m = Meta::default();
    if let Some(t) = lower.find("<title") {
        if let Some(gt) = lower[t..].find('>') {
            let s = t + gt + 1;
            let e = lower[s..].find("</title").map(|x| s + x).unwrap_or(head.len());
            m.title = entities(&head[s..e]);
        }
    }
    let (mut og_title, mut og_desc) = (String::new(), String::new());
    for tag in tags(head, &lower, "meta") {
        let a = attrs(tag);
        let key = a.get("property").or_else(|| a.get("name")).map(|k| k.to_ascii_lowercase()).unwrap_or_default();
        let content = entities(a.get("content").map(String::as_str).unwrap_or(""));
        match key.as_str() {
            "description" if m.desc.is_empty() => m.desc = content,
            "og:description" if og_desc.is_empty() => og_desc = content,
            "og:title" if og_title.is_empty() => og_title = content,
            "og:image" | "og:image:url" | "twitter:image" if m.og.is_empty() => m.og = content,
            "keywords" if m.keywords.is_empty() => m.keywords = content,
            _ => {}
        }
    }
    let mut touch = String::new();
    for tag in tags(head, &lower, "link") {
        let a = attrs(tag);
        let rel = a.get("rel").map(|r| r.to_ascii_lowercase()).unwrap_or_default();
        let href = a.get("href").cloned().unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        if rel.split_whitespace().any(|r| r == "icon") && m.icon.is_empty() {
            m.icon = href;
        } else if rel.starts_with("apple-touch-icon") && touch.is_empty() {
            touch = href;
        }
    }
    if m.icon.is_empty() {
        m.icon = touch;
    }
    if m.title.is_empty() {
        m.title = og_title;
    }
    if m.desc.is_empty() {
        m.desc = og_desc;
    }
    m.title_cut = m.title.chars().count() > 100;
    m.desc_cut = m.desc.chars().count() > 300;
    m.title = cut(m.title, 100);
    m.desc = cut(m.desc, 300);
    m.keywords = cut(m.keywords, 300);
    m
}

/// Where a picture of the page is, for fetching from the same site: its path (/img/a.png), or its bytes when written into
/// the page (data:...;base64,...). Pictures on other sites are left out (Explore never reaches outside the site).
pub enum Src {
    Path(String),
    Data(Vec<u8>),
    /// A picture on an ordinary web address (http or https), fetched from there.
    Web(String),
}

pub fn source(href: &str, id: &str, page_path: &str) -> Option<Src> {
    let h = href.trim();
    if let Some(rest) = h.strip_prefix("data:") {
        let (head, data) = rest.split_once(',')?;
        return if head.ends_with(";base64") { base64_decode(data).map(Src::Data) } else { None };
    }
    let lower = h.to_ascii_lowercase();
    for scheme in ["https://", "http://", "//"] {
        if let Some(rest) = lower.strip_prefix(scheme) {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("");
            let Some(k) = crate::keys::key_from(host) else {
                // An ordinary web address (not a .d or .dec name).
                if crate::keys::ending_of(host).is_some() || scheme == "//" && host.is_empty() {
                    return None;
                }
                return Some(Src::Web(if scheme == "//" { format!("https:{h}") } else { h.to_string() }));
            };
            if crate::keys::encode_id(&k) != id {
                return None;
            }
            let path = &h[scheme.len() + rest.find('/').unwrap_or(rest.len())..];
            return Some(Src::Path(if path.is_empty() { "/".into() } else { path.to_string() }));
        }
    }
    if h.starts_with('/') {
        return Some(Src::Path(h.to_string()));
    }
    let base = &page_path[..page_path.rfind('/').map(|i| i + 1).unwrap_or(0)];
    Some(Src::Path(format!("{}{h}", if base.is_empty() { "/" } else { base })))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
        if out.len() > 1_000_000 {
            return None;
        }
    }
    Some(out)
}

/// A picture's width and height from its header (PNG, GIF, BMP, JPEG, WebP, ICO; SVG from its width/height or viewBox).
pub fn image_size(b: &[u8]) -> Option<(u32, u32)> {
    let be32 = |i: usize| b.get(i..i + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()));
    let le16 = |i: usize| b.get(i..i + 2).map(|x| u16::from_le_bytes(x.try_into().unwrap()) as u32);
    let le32 = |i: usize| b.get(i..i + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
    match image_kind_raw(b)? {
        "png" => Some((be32(16)?, be32(20)?)),
        "gif" => Some((le16(6)?, le16(8)?)),
        "bmp" => Some((le32(18)?, le32(22)?.min(0x7fff_ffff))),
        "ico" => {
            // The largest of its pictures (0 means 256).
            let n = le16(4)? as usize;
            (0..n.min(64)).map(|i| {
                let w = *b.get(6 + 16 * i)? as u32;
                let h = *b.get(7 + 16 * i)? as u32;
                Some((if w == 0 { 256 } else { w }, if h == 0 { 256 } else { h }))
            }).collect::<Option<Vec<_>>>()?.into_iter().max()
        }
        "jpg" => {
            let mut i = 2;
            while i + 9 < b.len() {
                if b[i] != 0xFF {
                    return None;
                }
                let m = b[i + 1];
                let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
                if (0xC0..=0xCF).contains(&m) && m != 0xC4 && m != 0xC8 && m != 0xCC {
                    return Some((u16::from_be_bytes([b[i + 7], b[i + 8]]) as u32, u16::from_be_bytes([b[i + 5], b[i + 6]]) as u32));
                }
                i += 2 + len;
            }
            None
        }
        "webp" => match b.get(12..16)? {
            b"VP8 " => Some((le16(26)? & 0x3fff, le16(28)? & 0x3fff)),
            b"VP8L" => {
                let v = le32(21)?;
                Some(((v & 0x3fff) + 1, ((v >> 14) & 0x3fff) + 1))
            }
            b"VP8X" => {
                let w = le32(24)? & 0xff_ffff;
                let h = le32(27)? & 0xff_ffff;
                Some((w + 1, h + 1))
            }
            _ => None,
        },
        _ => {
            // SVG: the numbers in its width and height (or viewBox), so a huge drawing is refused.
            let head = String::from_utf8_lossy(&b[..b.len().min(2048)]).to_ascii_lowercase();
            let tag = &head[head.find("<svg")?..];
            let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
            let num = |k: &str| -> Option<f64> {
                let at = tag.find(&format!(" {k}="))? + k.len() + 2;
                let v: String = tag.get(at..)?.trim_start_matches(['"', '\'']).chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                v.parse().ok()
            };
            let (w, h) = match (num("width"), num("height")) {
                (Some(w), Some(h)) => (w, h),
                _ => {
                    let at = tag.find("viewbox=")? + 8;
                    let v: Vec<f64> = tag.get(at..)?.trim_start_matches(['"', '\'']).split(['"', '\'']).next()?.split([' ', ',']).filter_map(|x| x.parse().ok()).collect();
                    (*v.get(2)?, *v.get(3)?)
                }
            };
            Some((w as u32, h as u32))
        }
    }
}

/// The picture's kind, if it is one the window can show and small enough: at most 512 KB (64 KB for SVG) and 4096×4096
/// pixels (a small file that would open as a huge picture is refused).
pub fn image_kind(b: &[u8]) -> Option<&'static str> {
    let kind = image_kind_raw(b)?;
    if b.len() > if kind == "svg" { 64 * 1024 } else { 512 * 1024 } {
        return None;
    }
    let (w, h) = image_size(b)?;
    (w > 0 && h > 0 && w <= 4096 && h <= 4096).then_some(kind)
}

fn image_kind_raw(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG") {
        Some("png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpg")
    } else if b.starts_with(b"GIF8") {
        Some("gif")
    } else if b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("webp")
    } else if b.starts_with(&[0, 0, 1, 0]) {
        Some("ico")
    } else if b.starts_with(b"BM") {
        Some("bmp")
    } else {
        let head = String::from_utf8_lossy(&b[..b.len().min(1024)]).to_ascii_lowercase();
        if head.contains("<svg") { Some("svg") } else { None }
    }
}

/// A picture from an ordinary web address: https checked against this computer's list of authorities, up to 1 MB, following
/// up to three redirects.
/// When each web host was last asked for a picture: at most once an hour per host from this node, so sites cannot turn
/// every Grove into a flood against someone else's server.
static WEB_ASKED: std::sync::LazyLock<Mutex<std::collections::HashMap<String, u64>>> = std::sync::LazyLock::new(Default::default);

/// VPN mode: pictures are fetched over IPv4 only (an IPv6 route may go around the VPN and show this computer's own address).
pub static WEB_V4_ONLY: AtomicBool = AtomicBool::new(false);
/// Tor and relay modes: no picture is fetched from the ordinary web at all (it would go out directly, from this computer).
pub static NO_WEB: AtomicBool = AtomicBool::new(false);

/// Whether `host` may be asked for a picture now (not asked in the last hour); if so, marks it asked.
fn web_stamp(host: &str) -> bool {
    let now = crate::status::now();
    let mut asked = WEB_ASKED.lock().unwrap();
    if asked.len() > 20_000 {
        asked.retain(|_, t| now.saturating_sub(*t) < 3600);
    }
    let key = host.to_ascii_lowercase();
    if asked.get(&key).is_some_and(|t| now.saturating_sub(*t) < 3600) {
        return false;
    }
    asked.insert(key, now);
    true
}

pub async fn web_get(url: &str) -> Option<Vec<u8>> {
    use http_body_util::BodyExt;
    if NO_WEB.load(Ordering::Relaxed) {
        return None;
    }
    let mut url = url.to_string();
    // Once an hour per host: the first address's host is stamped once, before any request; a redirect to a host already
    // asked in this same fetch is not checked again (a site's own redirects still work), one to another host is.
    let first: hyper::Uri = url.parse().ok()?;
    let mut stamped: Vec<String> = Vec::new();
    if !web_stamp(first.host()?) {
        return None;
    }
    stamped.push(first.host()?.to_ascii_lowercase());
    for _ in 0..4 {
        let uri: hyper::Uri = url.parse().ok()?;
        let host = uri.host()?.to_string();
        let https = uri.scheme_str() == Some("https");
        // Encrypted only: a plain http fetch would show every Grove user's interest to anyone on the way.
        if !https {
            return None;
        }
        // Web ports only.
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        if port != 80 && port != 443 {
            return None;
        }
        if !stamped.contains(&host.to_ascii_lowercase()) {
            if !web_stamp(&host) {
                return None;
            }
            stamped.push(host.to_ascii_lowercase());
        }
        // Only public addresses: never this computer or the home network (checked on every redirect too), and the address
        // checked is the one connected to.
        let host_l = host.to_ascii_lowercase();
        if host_l.ends_with(".localhost") || host_l == "localhost" || crate::keys::ending_of(&host_l).is_some() {
            return None;
        }
        let addr = tokio::net::lookup_host((host.trim_start_matches('[').trim_end_matches(']'), port)).await.ok()?
            .find(|a| crate::reach::is_global(a.ip()) && (a.is_ipv4() || !WEB_V4_ONLY.load(Ordering::Relaxed)))?;
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
        let req = Request::get(path).header("host", &host).header("user-agent", "Grove Explore")
            .body(http_body_util::Empty::<bytes::Bytes>::new()).ok()?;
        let res = if https {
            let mut roots = rustls::RootCertStore::empty();
            // The list of authorities where each kind of Linux keeps it (Debian and Ubuntu, Fedora and Red Hat, openSUSE): the
            // first one that reads.
            let pem = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"]
                .iter().find_map(|p| std::fs::read(p).ok())?;
            for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem).flatten() {
                let _ = roots.add(c);
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions().ok()?.with_root_certificates(roots).with_no_client_auth();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(host.clone()).ok()?, tcp).await.ok()?;
            let (mut s, c) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.ok()?;
            tokio::spawn(c);
            s.send_request(req).await.ok()?
        } else {
            let (mut s, c) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await.ok()?;
            tokio::spawn(c);
            s.send_request(req).await.ok()?
        };
        if res.status().is_redirection() {
            let loc = res.headers().get("location")?.to_str().ok()?.to_string();
            url = if loc.starts_with("http://") || loc.starts_with("https://") { loc } else {
                format!("{}://{}{}{}", if https { "https" } else { "http" }, uri.authority()?.as_str(), if loc.starts_with('/') { "" } else { "/" }, loc)
            };
            continue;
        }
        // Only a picture is read, and at most 512 KB of it.
        let ctype = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        if !res.status().is_success() || !ctype.starts_with("image/") {
            return None;
        }
        return Some(http_body_util::Limited::new(res.into_body(), 512 * 1024).collect().await.ok()?.to_bytes().to_vec());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postings_are_signed() {
        let secret = [9u8; 32];
        let site = crate::keys::encode_id(&crate::keys::public_key(&secret));
        let mut p = Posting { site, title: "T".into(), desc: "D".into(), tags: vec![], words: words_of(&["Fresh bread, Bakery"]),
            at: crate::status::now(), nonce: 0, nonce2: 0, sig: String::new() };
        WORK_BITS.store(8, Ordering::Relaxed);
        p.nonce = p.solve(8);
        let t = std::time::Instant::now();
        MEMORY_BITS.store(8, Ordering::Relaxed);
        p.nonce2 = p.solve_memory(8);
        let solve = t.elapsed();
        let t = std::time::Instant::now();
        assert!(p.memory_ok());
        let check = t.elapsed();
        println!("memory-hard work: solve {solve:?}, check {check:?}");
        let p = p.sign(&secret);
        assert_eq!(p.words, vec!["fresh", "bread", "bakery"]);
        assert!(p.valid());
        let mut bad = p.clone();
        bad.title = "Other".into();
        assert!(!bad.valid());
    }

    #[test]
    fn reads_the_head() {
        let html = r#"<!doctype html><html><head><meta charset=utf-8><TITLE> Bread &amp; Co </TITLE>
<meta name="description" content="Fresh every morning.">
<meta property='og:image' content="/img/card.png"/>
<link rel="shortcut icon" href="favicon.svg"></head><body><title>not this</title>"#;
        let m = parse(html);
        assert_eq!(m, Meta { title: "Bread & Co".into(), desc: "Fresh every morning.".into(), og: "/img/card.png".into(), icon: "favicon.svg".into(), keywords: String::new(), title_cut: false, desc_cut: false });
    }

    #[test]
    fn og_fallbacks() {
        let m = parse(r#"<head><meta property="og:title" content="T"><meta property="og:description" content="D"><meta name="keywords" content="a, b"></head>"#);
        assert_eq!(m.keywords, "a, b");
        assert_eq!((m.title.as_str(), m.desc.as_str()), ("T", "D"));
    }

    #[test]
    fn sources_stay_on_the_site() {
        let id = crate::keys::encode_id(&[3u8; 32]);
        assert!(matches!(source("https://example.com/a.png", &id, "/"), Some(Src::Web(u)) if u == "https://example.com/a.png"));
        assert!(matches!(source("https://other.d/a.png", &id, "/"), None));
        assert!(matches!(source(&format!("https://{id}.d/a.png"), &id, "/"), Some(Src::Path(p)) if p == "/a.png"));
        assert!(matches!(source("img/a.png", &id, "/blog/post"), Some(Src::Path(p)) if p == "/blog/img/a.png"));
        assert!(matches!(source("data:image/png;base64,iVBORw==", &id, "/"), Some(Src::Data(b)) if b.starts_with(b"\x89PNG")));
    }
}

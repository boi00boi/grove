//! Where a site's computer is, kept in the BitTorrent Mainline DHT (BEP 44 mutable items): the record is keyed by the site's
//! public key and signed by it, so any peer can check it and nobody else can change it.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Record {
    pub v: u32,
    /// Addresses where the site's computer answers (TLS on TCP).
    pub addrs: Vec<SocketAddr>,
    /// Its QUIC (UDP) port on the same addresses, for hole punching through routers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<u16>,
    /// The owner turned the site off: it answers nothing (Explore shows it as inactive).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
    /// The owner removed the site: it is gone for good (Explore drops it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gone: bool,
}

/// The search index's places: every word (and every node) has a 256-bit hash; at level L (0, 8 or 16 bits) the place is the
/// first L bits of it. A node announces itself at its own place on each level; a word's postings go to the nodes at the
/// deepest level where its place has nodes. As the network grows, words spread over 256, then 65,536 places.
pub const LEVELS: [u8; 3] = [16, 8, 0];

pub fn place(level: u8, hash: &[u8; 32]) -> mainline::Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(crate::net::tag("index"));
    h.update([level]);
    let bits = level as usize;
    let mut prefix = hash[..bits.div_ceil(8)].to_vec();
    if bits % 8 != 0 {
        if let Some(last) = prefix.last_mut() {
            *last &= 0xffu8 << (8 - bits % 8);
        }
    }
    h.update(&prefix);
    mainline::Id::from_bytes(&h.finalize()[..20]).unwrap()
}

/// The DHT "torrent" every node with sites announces itself under, so Explore can find nodes (and, through them, sites).
fn explore_id() -> mainline::Id {
    mainline::Id::from_bytes(&digest(&crate::net::tag("explore"), &[0u8; 32])[..20]).unwrap()
}

/// What a visitor leaves for an owner when it knocks: its QUIC port and its IPv6 addresses (IPv4 comes from the DHT itself).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Knock {
    pub port: u16,
    pub v6: Vec<std::net::Ipv6Addr>,
}

fn digest(tag: &[u8], key: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(tag);
    h.update(key);
    h.finalize().as_slice().try_into().unwrap()
}

/// A knock sealed to the site's own key (X25519 from its Ed25519 key, ChaCha20-Poly1305): anyone can store it under the
/// knock key, only the site's owner can read the visitor's addresses in it.
#[derive(Serialize, Deserialize)]
struct Sealed {
    e: String,
    n: String,
    c: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

fn seal_key(shared: &[u8; 32], eph: &[u8; 32]) -> ring::aead::LessSafeKey {
    let mut h = sha2::Sha256::new();
    use sha2::Digest;
    h.update(crate::net::tag("knock seal"));
    h.update(shared);
    h.update(eph);
    let k: [u8; 32] = h.finalize().into();
    ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &k).expect("key"))
}

/// Seals a knock for the owner of `site` (its public key).
pub fn seal(site: &[u8; 32], knock: &Knock) -> Option<Vec<u8>> {
    use curve25519_dalek::MontgomeryPoint;
    let owner = ed25519_dalek::VerifyingKey::from_bytes(site).ok()?.to_montgomery();
    let secret = crate::store::random32();
    let eph = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
    let shared = owner.mul_clamped(secret).to_bytes();
    let nonce: [u8; 12] = crate::store::random32()[..12].try_into().ok()?;
    let mut data = serde_json::to_vec(knock).ok()?;
    seal_key(&shared, &eph).seal_in_place_append_tag(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::empty(), &mut data).ok()?;
    serde_json::to_vec(&Sealed { e: hex(&eph), n: hex(&nonce), c: hex(&data) }).ok()
}

/// Opens a sealed knock with the site's own secret key.
pub fn open_sealed(secret: &[u8; 32], bytes: &[u8]) -> Option<Knock> {
    use curve25519_dalek::MontgomeryPoint;
    let s: Sealed = serde_json::from_slice(bytes).ok()?;
    let eph: [u8; 32] = unhex(&s.e)?.try_into().ok()?;
    let nonce: [u8; 12] = unhex(&s.n)?.try_into().ok()?;
    let mut data = unhex(&s.c)?;
    let scalar = ed25519_dalek::SigningKey::from_bytes(secret).to_scalar_bytes();
    let shared = MontgomeryPoint(eph).mul_clamped(scalar).to_bytes();
    // A low-order point gives an all-zero secret that anyone knows: refused.
    if shared == [0u8; 32] {
        return None;
    }
    let plain = seal_key(&shared, &eph).open_in_place(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::empty(), &mut data).ok()?;
    serde_json::from_slice(plain).ok()
}

/// The hour now (knock places change every hour: who visited a site cannot be listed for longer than that).
fn hour() -> u64 {
    crate::status::now() / 3600
}

/// Where visitors of `site` knock in a given hour: a DHT "torrent" only Grove uses, named from the site's key and the hour.
fn knock_id(site: &[u8; 32], hour: u64) -> mainline::Id {
    mainline::Id::from_bytes(&digest(&crate::net::tag(&format!("knock {hour}")), site)[..20]).unwrap()
}

/// A key anyone can derive from the site's key and the hour, under which a visitor leaves its IPv6 addresses (salt: its
/// public IPv4).
fn knock_key(site: &[u8; 32], hour: u64) -> mainline::SigningKey {
    mainline::SigningKey::from_bytes(&digest(&crate::net::tag(&format!("knock key {hour}")), site))
}

/// A site's subnames (C: blog.<site>.d → another site's key), signed by the site's own key and kept beside its address record
/// in the DHT under the salt "names". Only the site's owner can change it.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Names {
    pub v: u32,
    pub names: std::collections::BTreeMap<String, String>,
}



/// Records and subname lists kept in memory, at most this many each (the oldest go first).
const CACHE_MAX: usize = 10_000;

/// Keeps `v` under `key`; past CACHE_MAX entries the oldest go (a scan, only when full: once per CACHE_MAX / 10 inserts).
fn cache_put<V>(cache: &Mutex<HashMap<[u8; 32], (Instant, V)>>, key: [u8; 32], v: V) {
    let mut c = cache.lock().unwrap();
    c.insert(key, (Instant::now(), v));
    if c.len() > CACHE_MAX {
        let mut ages: Vec<Instant> = c.values().map(|(t, _)| *t).collect();
        let cut = CACHE_MAX / 10;
        ages.select_nth_unstable(cut);
        let limit = ages[cut];
        c.retain(|_, (t, _)| *t > limit);
    }
}

pub struct Records {
    /// The DHT part; replaced (rejoined) when it is alone and nodes on the home network appear.
    dht: std::sync::RwLock<Arc<mainline::Dht>>,
    /// How it was started (to start it again the same way).
    start: (Vec<String>, Option<std::net::Ipv4Addr>, u16),
    cache: Mutex<HashMap<[u8; 32], (Instant, Record)>>,
    names_cache: Mutex<HashMap<[u8; 32], (Instant, Names)>>,
}

/// Testing only (grove-node run --no-default-bootstrap): start only from the saved lists.
pub static NO_DEFAULT_BOOTSTRAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A signed item older than this is treated as gone: owners send theirs again at least every hour, so an old copy someone
/// stores again (to bring back a site its owner turned off or removed) is not believed.
const MAX_AGE_MS: i64 = 3 * 3600 * 1000;

fn fresh(item: Option<mainline::MutableItem>) -> Option<mainline::MutableItem> {
    // Without a clock nothing is fresh.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis() as i128;
    // Neither too old (a replayed copy) nor from the future (it would block the owner's real ones); in i128, so no seq a
    // sender picks can overflow.
    item.filter(|i| {
        let seq = i.seq() as i128;
        now - seq < MAX_AGE_MS as i128 && seq - now < 5 * 60 * 1000
    })
}

#[allow(deprecated)]
impl Records {
    /// Starts this node's part of the DHT. With no bootstrap given (the public network): the usual well-known nodes, and
    /// also every node this computer knew last time (`known`), so it can join even if those well-known servers are gone.
    /// The same, with the DHT on one address of this computer (testing many nodes on one computer).
    pub fn start_at(bootstrap: &[String], known: &[String], bind: Option<std::net::Ipv4Addr>, port: u16) -> Result<Self> {
        let dht = Self::build(bootstrap, known, bind, port)?;
        Ok(Records { dht: std::sync::RwLock::new(Arc::new(dht)), start: (bootstrap.to_vec(), bind, port),
            cache: Mutex::new(HashMap::new()), names_cache: Mutex::new(HashMap::new()) })
    }

    fn build(bootstrap: &[String], known: &[String], bind: Option<std::net::Ipv4Addr>, port: u16) -> Result<mainline::Dht> {
        let mut b = mainline::Dht::builder();
        if let Some(ip) = bind {
            b.bind_address(ip);
        }
        if port != 0 {
            b.port(port);
        }
        // Testing on one computer: answer other nodes at once (on the Internet a reachable node starts doing so by itself after
        // about 15 minutes; one behind a router never does).
        if crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) {
            b.server_mode();
        }
        b.bootstrap(&Self::ways_in(bootstrap, known));
        b.build().context("the DHT could not start")
    }

    /// Every way into the DHT, together: a given bootstrap (test networks), else BitTorrent's start-up servers AND the saved
    /// lists (the library's "extra" bootstrap would replace its own servers, not add to them).
    fn ways_in(bootstrap: &[String], known: &[String]) -> Vec<String> {
        if !bootstrap.is_empty() {
            return bootstrap.to_vec();
        }
        let mut all: Vec<String> = known.to_vec();
        if !NO_DEFAULT_BOOTSTRAP.load(std::sync::atomic::Ordering::Relaxed) {
            all.extend(mainline::DEFAULT_BOOTSTRAP_NODES.iter().map(|s| s.to_string()));
        }
        all
    }

    fn dht(&self) -> Arc<mainline::Dht> {
        self.dht.read().unwrap().clone()
    }

    /// Starts the DHT part again from these nodes (computers on the home network), on the same port: the old one is
    /// stopped first (its port is free again once its last lookup ends; tried for up to 30 seconds).
    pub async fn rejoin(&self, from: Vec<String>, known: Vec<String>) -> Result<()> {
        let (bootstrap, bind, port) = self.start.clone();
        // The new nodes AND every usual way in (start-up servers, saved lists): nodes on a local network can add a way in,
        // never become the only one.
        let mut list = from;
        list.extend(self.dht().to_bootstrap());
        list.extend(Self::ways_in(&bootstrap, &known));
        // An empty stand-in while the port is freed (nothing is asked of it meanwhile).
        let placeholder = mainline::Dht::builder().no_bootstrap().port(0).build()?;
        let old = std::mem::replace(&mut *self.dht.write().unwrap(), Arc::new(placeholder));
        drop(old);
        for _ in 0..60 {
            let (l, b2) = (list.clone(), bind);
            match tokio::task::spawn_blocking(move || {
                let mut b = mainline::Dht::builder();
                if let Some(ip) = b2 {
                    b.bind_address(ip);
                }
                if port != 0 {
                    b.port(port);
                }
                if crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) {
                    b.server_mode();
                }
                b.bootstrap(&l).build()
            }).await? {
                Ok(d) => {
                    *self.dht.write().unwrap() = Arc::new(d);
                    return Ok(());
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
            }
        }
        bail!("the DHT's port did not come free")
    }

    /// How many DHT nodes this node knows right now.
    pub fn table_size(&self) -> usize {
        self.dht().to_bootstrap().len()
    }

    /// The UDP port of this node's own part of the DHT.
    pub fn dht_port(&self) -> u16 {
        self.dht().info().local_addr().port()
    }

    /// The DHT nodes this node knows now (to start from next time).
    pub fn known_nodes(&self) -> Vec<String> {
        self.dht().to_bootstrap()
    }

    /// Our public address as the DHT sees it (IPv4), if known.
    pub fn public_ip(&self) -> Option<std::net::Ipv4Addr> {
        self.dht().info().public_address().map(|a| *a.ip())
    }

    pub async fn publish(&self, secret: [u8; 32], record: Record) -> Result<()> {
        let dht = self.dht();
        let value = serde_json::to_vec(&record)?;
        if value.len() > 1000 {
            bail!("too many addresses for one record");
        }
        tokio::task::spawn_blocking(move || -> Result<()> {
            let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
            let salt = crate::net::tag("addr");
            let item = mainline::MutableItem::new(crate::keys::signing_key(&secret), &value, seq, Some(&salt));
            dht.put_mutable(item, None).map_err(|e| anyhow::anyhow!("{e:?}"))?;
            Ok(())
        })
        .await?
    }

    /// The most recent signed record of `key`, from a 60-second cache or the DHT.
    pub async fn resolve(&self, key: [u8; 32]) -> Result<Record> {
        if let Some((at, r)) = self.cache.lock().unwrap().get(&key) {
            if at.elapsed() < Duration::from_secs(60) {
                return Ok(r.clone());
            }
        }
        let dht = self.dht();
        let item = fresh(tokio::task::spawn_blocking(move || dht.get_mutable_most_recent(&key, Some(&crate::net::tag("addr")))).await?);
        let item = item.context("no record of this key was found: its computer may be off")?;
        let record: Record = serde_json::from_slice(item.value()).context("the record is not valid")?;
        cache_put(&self.cache, key, record.clone());
        Ok(record)
    }

    /// The newest record of `key` straight from the DHT (no cache): None when the network has none.
    pub async fn resolve_fresh(&self, key: [u8; 32]) -> Option<Record> {
        let dht = self.dht();
        let item = fresh(tokio::task::spawn_blocking(move || dht.get_mutable_most_recent(&key, Some(&crate::net::tag("addr")))).await.ok()?)?;
        let record: Record = serde_json::from_slice(item.value()).ok()?;
        cache_put(&self.cache, key, record.clone());
        Some(record)
    }

    /// This node has sites: say so under the Explore id (the DHT keeps the public IPv4 and this port).
    pub async fn announce_explore(&self, port: u16) {
        let dht = self.dht();
        let _ = tokio::task::spawn_blocking(move || dht.announce_peer(explore_id(), Some(port))).await;
    }

    /// This node holds part of the search index: announce it at its place on every level.
    pub async fn announce_index(&self, node: [u8; 32], port: u16) {
        let dht = self.dht();
        let _ = tokio::task::spawn_blocking(move || {
            for l in LEVELS {
                let _ = dht.announce_peer(place(l, &node), Some(port));
            }
        }).await;
    }

    /// The nodes holding the index at one place.
    pub async fn index_peers(&self, at: mainline::Id) -> Vec<std::net::SocketAddrV4> {
        let dht = self.dht();
        tokio::task::spawn_blocking(move || {
            let mut all: Vec<std::net::SocketAddrV4> = dht.get_peers(at).flatten().collect();
            all.sort();
            all.dedup();
            all
        })
        .await
        .unwrap_or_default()
    }

    /// Nodes that announced they have sites.
    pub async fn explore_peers(&self) -> Vec<std::net::SocketAddrV4> {
        let dht = self.dht();
        tokio::task::spawn_blocking(move || {
            let mut all: Vec<std::net::SocketAddrV4> = dht.get_peers(explore_id()).flatten().collect();
            all.sort();
            all.dedup();
            all
        })
        .await
        .unwrap_or_default()
    }

    /// A site's tags, signed by its key, beside its address record (salt "tags").
    pub async fn publish_tags(&self, secret: [u8; 32], tags: &[crate::store::Tag]) -> Result<()> {
        let dht = self.dht();
        let value = serde_json::to_vec(&crate::store::compact(tags))?;
        if value.len() > 1000 {
            bail!("too many tags for one site");
        }
        tokio::task::spawn_blocking(move || -> Result<()> {
            let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
            let salt = crate::net::tag("tags");
            let item = mainline::MutableItem::new(crate::keys::signing_key(&secret), &value, seq, Some(&salt));
            dht.put_mutable(item, None).map_err(|e| anyhow::anyhow!("{e:?}"))?;
            Ok(())
        })
        .await?
    }

    /// A site's tags from the DHT (None when it published none).
    pub async fn tags(&self, key: [u8; 32]) -> Option<Vec<crate::store::Tag>> {
        let dht = self.dht();
        let item = fresh(tokio::task::spawn_blocking(move || dht.get_mutable_most_recent(&key, Some(&crate::net::tag("tags")))).await.ok()?)?;
        let pairs: Vec<[String; 2]> = serde_json::from_slice(item.value()).ok()?;
        crate::store::check_tags(pairs.into_iter().map(|[name, c]| crate::store::Tag { name, color: format!("#{c}") }).collect()).ok()
    }

    pub async fn publish_names(&self, secret: [u8; 32], names: Names) -> Result<()> {
        let dht = self.dht();
        let value = serde_json::to_vec(&names)?;
        if value.len() > 1000 {
            bail!("too many subnames for one site");
        }
        tokio::task::spawn_blocking(move || -> Result<()> {
            let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
            let salt = crate::net::tag("names");
            let item = mainline::MutableItem::new(crate::keys::signing_key(&secret), &value, seq, Some(&salt));
            dht.put_mutable(item, None).map_err(|e| anyhow::anyhow!("{e:?}"))?;
            Ok(())
        })
        .await?
    }

    /// A site's subnames, from a 60-second cache or the DHT (none when it has published none).
    pub async fn names(&self, key: [u8; 32]) -> Names {
        if let Some((at, n)) = self.names_cache.lock().unwrap().get(&key) {
            // An empty list is asked again sooner: the owner may have just added a subname.
            if at.elapsed() < Duration::from_secs(if n.names.is_empty() { 10 } else { 60 }) {
                return n.clone();
            }
        }
        let dht = self.dht();
        let item = fresh(tokio::task::spawn_blocking(move || dht.get_mutable_most_recent(&key, Some(&crate::net::tag("names")))).await.ok().flatten());
        let names: Names = item.and_then(|i| serde_json::from_slice(i.value()).ok()).unwrap_or_default();
        cache_put(&self.names_cache, key, names.clone());
        names
    }

    /// The visitor's knock: announce its QUIC port under the site's knock id, and leave its IPv6 addresses.
    pub async fn knock(&self, site: [u8; 32], knock: Knock) -> Result<()> {
        let dht = self.dht();
        let salt = self.public_ip().map(|ip| ip.to_string());
        tokio::task::spawn_blocking(move || -> Result<()> {
            let h = hour();
            dht.announce_peer(knock_id(&site, h), Some(knock.port)).map_err(|e| anyhow::anyhow!("{e:?}"))?;
            if let (Some(salt), false) = (salt, knock.v6.is_empty()) {
                let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
                // Sealed: only the site's owner can read these addresses.
                let sealed = seal(&site, &knock).ok_or_else(|| anyhow::anyhow!("the knock could not be sealed"))?;
                let item = mainline::MutableItem::new(knock_key(&site, h), &sealed, seq, Some(salt.as_bytes()));
                let _ = dht.put_mutable(item, None);
            }
            Ok(())
        })
        .await?
    }

    /// The owner's side: who knocked on `site` lately (their public IPv4 and QUIC port).
    pub async fn knocks(&self, site: [u8; 32]) -> Vec<std::net::SocketAddrV4> {
        let dht = self.dht();
        tokio::task::spawn_blocking(move || {
            // This hour's knocks and the last hour's (a visitor knocking just before the hour turned).
            let h = hour();
            let mut all: Vec<std::net::SocketAddrV4> = dht.get_peers(knock_id(&site, h)).flatten()
                .chain(dht.get_peers(knock_id(&site, h.saturating_sub(1))).flatten()).collect();
            all.sort();
            all.dedup();
            all
        })
        .await
        .unwrap_or_default()
    }

    /// The IPv6 addresses a visitor seen at `ip` left with its knock (opened with the site's secret key).
    pub async fn knock_v6(&self, secret: [u8; 32], ip: std::net::Ipv4Addr) -> Option<Knock> {
        let site = crate::keys::public_key(&secret);
        let dht = self.dht();
        let salt = ip.to_string();
        let item = tokio::task::spawn_blocking(move || {
            let h = hour();
            fresh(dht.get_mutable_most_recent(&knock_key(&site, h).verifying_key().to_bytes(), Some(salt.as_bytes())))
                .or_else(|| fresh(dht.get_mutable_most_recent(&knock_key(&site, h.saturating_sub(1)).verifying_key().to_bytes(), Some(salt.as_bytes()))))
        })
        .await
        .ok()??;
        open_sealed(&secret, item.value())
    }

    pub fn forget(&self, key: &[u8; 32]) {
        self.cache.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod seal_tests {
    #[test]
    fn only_the_owner_opens_a_knock() {
        let secret = [3u8; 32];
        let site = crate::keys::public_key(&secret);
        let knock = super::Knock { port: 4242, v6: vec!["2001:db8::7".parse().unwrap()] };
        let sealed = super::seal(&site, &knock).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("2001"), "no address in clear");
        let opened = super::open_sealed(&secret, &sealed).unwrap();
        assert_eq!((opened.port, opened.v6), (4242, knock.v6.clone()));
        assert!(super::open_sealed(&[4u8; 32], &sealed).is_none(), "another key cannot open it");
    }
}

impl std::fmt::Debug for Records {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Records")
    }
}

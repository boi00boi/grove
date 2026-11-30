//! QUIC (over UDP) beside TLS-over-TCP, for hole punching: when a visitor cannot connect to a site's computer directly
//! (a router that forwards nothing), the two computers send packets to each other at the same moment, and both routers let the
//! other side in because each believes it started the conversation. No relay carries any traffic.
//!
//! The arrangement goes through the DHT, with no server: the visitor "knocks" by announcing its address under an ID made from
//! the site's key (records.rs knock); the owner's node checks every few seconds who knocked and sends packets toward them while
//! the visitor keeps trying to connect. One UDP socket (the node's port) does everything: serving, visiting and punching.

use crate::records::Records;
use anyhow::Result;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn endpoint(port: u16, server: Option<rustls::ServerConfig>) -> Result<quinn::Endpoint> {
    let bind: SocketAddr = format!("[::]:{port}").parse()?;
    let mut ep = match server {
        Some(tls) => {
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
            let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            let mut t = quinn::TransportConfig::default();
            t.max_concurrent_bidi_streams(16u32.into()).max_concurrent_uni_streams(0u32.into())
                .max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
            sc.transport_config(Arc::new(t));
            quinn::Endpoint::server(sc, bind)?
        }
        None => quinn::Endpoint::client(bind)?,
    };
    // Outgoing punches use a configuration that trusts no one: they exist only to open the router, never to talk.
    ep.set_default_client_config(client_config([0u8; 32])?);
    Ok(ep)
}

/// A QUIC client configuration that accepts only the site whose key is `key`.
pub fn client_config(_key: [u8; 32]) -> Result<quinn::ClientConfig> {
    // No site name and no pinning here: the owner proves the site's key inside (serve.rs proof).
    let tls = crate::explore::hidden_client();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// The owner's side: every QUIC connection asks for one site by name; each stream carries one HTTP/1.1 connection.
pub async fn serve(ep: quinn::Endpoint, hosting: Arc<crate::serve::Hosting>) {
    // The same limits as TLS on TCP, and a sender must first prove it receives at its address (a Retry), so a forged
    // address costs this node nothing.
    let (all, conns) = (Arc::new(tokio::sync::Semaphore::new(1024)), Arc::new(crate::serve::Conns::default()));
    while let Some(incoming) = ep.accept().await {
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Some(guard) = conns.enter(incoming.remote_address().ip(), &all) else {
            incoming.refuse();
            continue;
        };
        let hosting = hosting.clone();
        tokio::spawn(async move {
            let guard = Arc::new(guard);
            let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), incoming).await else { return };
            let name = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|d| d.server_name)
                .unwrap_or_default();
            let id = name.trim_end_matches(".dec").to_string();
            let peer = conn.remote_address().ip().to_canonical();
            // No name: the site is named in each request and proven with the proof header (serve.rs answer_hidden).
            if id.is_empty() {
                let mut ekm = [0u8; 32];
                if conn.export_keying_material(&mut ekm, &crate::serve::proof_label(), b"").is_err() {
                    return;
                }
                let explore = hosting.explore.get().cloned();
                let started = Instant::now();
                while let Ok(Ok((send, recv))) = tokio::time::timeout(crate::serve::CONN_LIFETIME.saturating_sub(started.elapsed()), conn.accept_bi()).await {
                    let (hosting, explore, guard) = (hosting.clone(), explore.clone(), guard.clone());
                    let left = crate::serve::CONN_LIFETIME.saturating_sub(started.elapsed());
                    tokio::spawn(async move {
                        let _place = guard;
                        let io = TokioIo::new(tokio::io::join(recv, send));
                        let service = hyper::service::service_fn(move |req| crate::serve::answer_hidden(hosting.clone(), explore.clone(), ekm, req, peer));
                        let _ = tokio::time::timeout(left, crate::serve::http1().serve_connection(io, service).with_upgrades()).await;
                    });
                }
                return;
            }
            if hosting.site(&id).is_none() {
                return;
            }
            let started = Instant::now();
            while let Ok(Ok((send, recv))) = tokio::time::timeout(crate::serve::CONN_LIFETIME.saturating_sub(started.elapsed()), conn.accept_bi()).await {
                // Turned off or removed since: the connection ends.
                if hosting.site(&id).is_none() {
                    conn.close(0u32.into(), b"off");
                    return;
                }
                let (hosting, id, guard) = (hosting.clone(), id.clone(), guard.clone());
                let left = crate::serve::CONN_LIFETIME.saturating_sub(started.elapsed());
                tokio::spawn(async move {
                    let _place = guard;
                    let io = TokioIo::new(tokio::io::join(recv, send));
                    let service = hyper::service::service_fn(move |req| crate::serve::answer_live(hosting.clone(), id.clone(), req, peer));
                    let _ = tokio::time::timeout(left, crate::serve::http1().serve_connection(io, service).with_upgrades()).await;
                });
            }
        });
    }
}

/// VPN mode (set by whoever reads the node's settings): punches go to IPv4 only and no knock's IPv6 addresses are looked up
/// (an IPv6 route may go around the VPN and show this computer's own address).
pub static VPN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Which knockers to punch toward this pass: public addresses not punched in the last 20 seconds, in a random order, at most
/// 2 per IPv4 /24 and 16 in all (so neither old knocks nor one network can take every place).
fn pick_knockers(all: Vec<std::net::SocketAddrV4>, recent: &HashMap<SocketAddr, Instant>) -> Vec<std::net::SocketAddrV4> {
    use sha2::{Digest, Sha256};
    let salt = crate::store::random32();
    let mut all: Vec<std::net::SocketAddrV4> = all.into_iter()
        .filter(|v4| crate::reach::is_global((*v4.ip()).into()))
        .filter(|v4| !recent.get(&SocketAddr::V4(*v4)).is_some_and(|t| t.elapsed() < Duration::from_secs(20)))
        .collect();
    all.sort_by_cached_key(|a| { let h: [u8; 32] = Sha256::new().chain_update(salt).chain_update(a.to_string()).finalize().into(); h });
    let mut per_net: HashMap<[u8; 3], u32> = HashMap::new();
    let mut out = Vec::new();
    for a in all {
        let o = a.ip().octets();
        let n = per_net.entry([o[0], o[1], o[2]]).or_default();
        if *n >= 2 {
            continue;
        }
        *n += 1;
        out.push(a);
        if out.len() == 16 {
            break;
        }
    }
    out
}

/// The owner's side of a punch: every 3 seconds, look who knocked on each site and send packets toward them. Knocks are
/// anyone's to write, so: at most 16 knockers per site a pass, picked at random, at most 2 per IPv4 /24 (looked up at once,
/// each with a time limit), public addresses only, at most 4 IPv6 addresses per knock (none in VPN mode), and at most 120
/// punches a minute in all (no node can be made to flood another).
pub async fn punch_loop(ep: quinn::Endpoint, records: Arc<Records>, hosting: Arc<crate::serve::Hosting>,
    status: Arc<crate::status::Status>) {
    let mut recent: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut budget: (Instant, u32) = (Instant::now(), 0);
    loop {
        let sites: Vec<([u8; 32], [u8; 32])> = hosting.keys().iter().map(|(_, s)| (crate::keys::public_key(s), *s)).collect();
        for (site, secret) in &sites {
            let knockers = pick_knockers(records.knocks(*site).await, &recent);
            let vpn = VPN.load(std::sync::atomic::Ordering::Relaxed);
            let mut lookups = tokio::task::JoinSet::new();
            for v4 in knockers {
                let (records, secret) = (records.clone(), *secret);
                lookups.spawn(async move {
                    let mut targets = vec![SocketAddr::V4(v4)];
                    if vpn {
                        return targets;
                    }
                    let k = tokio::time::timeout(Duration::from_secs(3), records.knock_v6(secret, *v4.ip())).await.ok().flatten();
                    if let Some(k) = k {
                        targets.extend(k.v6.iter().filter(|ip| crate::reach::is_global((**ip).into())).take(4).map(|ip| SocketAddr::new((*ip).into(), k.port)));
                    }
                    targets
                });
            }
            while let Some(Ok(targets)) = lookups.join_next().await {
                for to in targets {
                    // VPN mode switched on meanwhile: no IPv6 at all.
                    if to.is_ipv6() && VPN.load(std::sync::atomic::Ordering::Relaxed) {
                        continue;
                    }
                    if recent.get(&to).is_some_and(|t| t.elapsed() < Duration::from_secs(20)) {
                        continue;
                    }
                    if budget.0.elapsed() > Duration::from_secs(60) {
                        budget = (Instant::now(), 0);
                    }
                    if budget.1 >= 120 {
                        continue;
                    }
                    budget.1 += 1;
                    recent.insert(to, Instant::now());
                    println!("A visitor knocked: punching toward {to}");
                    status.punched();
                    if let Ok(connecting) = ep.connect(to, &to.ip().to_string()) {
                        // The handshake is meant to fail; its first packets have already opened this side's router.
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(Duration::from_secs(5), connecting).await;
                        });
                    }
                }
            }
        }
        recent.retain(|_, t| t.elapsed() < Duration::from_secs(120));
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// The visitor's side: open QUIC connections to sites and keep them for the next requests.
pub struct Dialer {
    pub ep: quinn::Endpoint,
    pub port: u16,
    conns: Mutex<HashMap<[u8; 32], quinn::Connection>>,
}

impl Dialer {
    pub fn new(ep: quinn::Endpoint, port: u16) -> Self {
        Dialer { ep, port, conns: Mutex::new(HashMap::new()) }
    }

    pub fn cached(&self, key: &[u8; 32]) -> Option<quinn::Connection> {
        let mut conns = self.conns.lock().unwrap();
        match conns.get(key) {
            Some(c) if c.close_reason().is_none() => Some(c.clone()),
            Some(_) => {
                conns.remove(key);
                None
            }
            None => None,
        }
    }

    /// Closes and forgets the connection to a site (it was turned off or removed).
    pub fn forget(&self, key: &[u8; 32]) {
        if let Some(c) = self.conns.lock().unwrap().remove(key) {
            c.close(0u32.into(), b"gone");
        }
    }

    /// Keeps a connection for the next requests to the site `key`: only once the other side has proven it holds the site's
    /// key (the caller's proof probe), so a stranger answering at an address in the record is never reused for that site.
    pub fn remember(&self, key: [u8; 32], conn: quinn::Connection) {
        let mut conns = self.conns.lock().unwrap();
        // Closed ones go first; at most 1000 kept.
        conns.retain(|_, c| c.close_reason().is_none());
        if conns.len() >= 1000 && !conns.contains_key(&key) {
            return;
        }
        conns.insert(key, conn);
    }

    /// One try at each address at once; the first that answers wins. It is not kept: the caller proves it first, then calls
    /// `remember`.
    pub async fn try_all(&self, key: [u8; 32], id: &str, addrs: &[SocketAddr], wait: Duration) -> Option<quinn::Connection> {
        let config = client_config(key).ok()?;
        let mut tries = tokio::task::JoinSet::new();
        for addr in addrs {
            let _ = id;
            if let Ok(connecting) = self.ep.connect_with(config.clone(), *addr, &addr.ip().to_string()) {
                tries.spawn(async move { tokio::time::timeout(wait, connecting).await });
            }
        }
        while let Some(done) = tries.join_next().await {
            if let Ok(Ok(Ok(conn))) = done {
                return Some(conn);
            }
        }
        None
    }
}

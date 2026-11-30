//! The one-hop relay: a visitor's node can reach a site through another Grove node, so the site's computer sees the relay's
//! address, not the visitor's. The visitor's node runs its own end-to-end TLS 1.3 connection with the site's computer inside
//! the relay's tunnel and checks the owner's proof as always: the relay sees only encrypted bytes. A relay connects only to
//! the addresses in the named site's own signed record, and only after the computer at that address has proven to the relay
//! itself that it holds the site's key (never anywhere a visitor asks: it is not an open proxy), within limits.

use crate::{Body, boxed, text};
use hyper::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// At most this many tunnels at once, per network (IPv4 /24, IPv6 /48) and per wider network (IPv4 /16, IPv6 /32); each
/// lives at most the connection lifetime, and ends sooner when no byte moves either way for a minute.
const MAX_TUNNELS: usize = 128;
const MAX_PER_NETWORK: u32 = 8;
const MAX_PER_WIDE_NETWORK: u32 = 16;
const IDLE: Duration = Duration::from_secs(60);
/// How long the relay may take to find the site's record, have its computer prove itself and connect to it, all together;
/// and a visitor's whole setup through a relay.
const SETUP_TIME: Duration = Duration::from_secs(10);
const THROUGH_TIME: Duration = Duration::from_secs(20);
/// A computer proven to hold a site's key is trusted for that site for 10 minutes; at most this many remembered.
const PROVEN_FOR: Duration = Duration::from_secs(600);
const MAX_PROVEN: usize = 4096;
/// An address that failed to prove it holds a site's key, and a site with no record, are not tried again for a minute; at
/// most this many remembered of each.
const FAILED_FOR: Duration = Duration::from_secs(60);
const MAX_FAILED: usize = 4096;
/// At most this many relay requests per minute from one network (IPv4 /24, IPv6 /48); at most this many networks counted.
const MAX_ASKS: u32 = 30;
const ASK_WINDOW: Duration = Duration::from_secs(60);
const MAX_ASKERS: usize = 4096;

static TUNNELS: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_TUNNELS)));
static PER_NETWORK: LazyLock<Mutex<HashMap<(u8, u128), u32>>> = LazyLock::new(Default::default);
static PROVEN: LazyLock<Mutex<HashMap<([u8; 32], SocketAddr), Instant>>> = LazyLock::new(Default::default);
static FAILED: LazyLock<Mutex<HashMap<([u8; 32], SocketAddr), Instant>>> = LazyLock::new(Default::default);
static NO_RECORD: LazyLock<Mutex<HashMap<[u8; 32], Instant>>> = LazyLock::new(Default::default);
static ASKS: LazyLock<Mutex<HashMap<(u8, u128), (Instant, u32)>>> = LazyLock::new(Default::default);

/// Which kind of network a count is for, so that no two kinds ever share a counter.
const V4_NARROW: u8 = 1;
const V4_WIDE: u8 = 2;
const V6_NARROW: u8 = 3;
const V6_WIDE: u8 = 4;

/// The networks a tunnel counts against, with their caps: the asker's /24 (or /48) and /16 (or /32).
fn networks(ip: IpAddr) -> [((u8, u128), u32); 2] {
    let (narrow, wide) = match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let n = u32::from(v4) as u128;
            ((V4_NARROW, n >> 8), (V4_WIDE, n >> 16))
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            ((V6_NARROW, n >> 80), (V6_WIDE, n >> 96))
        }
    };
    [(narrow, MAX_PER_NETWORK), (wide, MAX_PER_WIDE_NETWORK)]
}

/// Counts one more relay request from `ip`'s network (IPv4 /24, IPv6 /48) in this minute; false once it has asked too often.
fn ask_allowed(ip: IpAddr) -> bool {
    let net = networks(ip)[0].0;
    let mut m = ASKS.lock().unwrap();
    if let Some((start, n)) = m.get_mut(&net) {
        if start.elapsed() >= ASK_WINDOW {
            (*start, *n) = (Instant::now(), 1);
            return true;
        }
        if *n >= MAX_ASKS {
            return false;
        }
        *n += 1;
        return true;
    }
    if m.len() >= MAX_ASKERS {
        m.retain(|_, (start, _)| start.elapsed() < ASK_WINDOW);
    }
    if m.len() >= MAX_ASKERS {
        // Still full of networks asking this minute: forget the one whose minute began first.
        if let Some(oldest) = m.iter().min_by_key(|(_, (start, _))| *start).map(|(k, _)| *k) {
            m.remove(&oldest);
        }
    }
    m.insert(net, (Instant::now(), 1));
    true
}

/// True if `k` was noted in `m` less than `keep` ago.
fn noted<K: Eq + Hash>(m: &Mutex<HashMap<K, Instant>>, k: &K, keep: Duration) -> bool {
    m.lock().unwrap().get(k).is_some_and(|at| at.elapsed() < keep)
}

/// Notes `k` in `m` as of now, keeping at most `max` (the expired ones go first, then the oldest).
fn note<K: Eq + Hash + Copy>(m: &Mutex<HashMap<K, Instant>>, k: K, keep: Duration, max: usize) {
    let mut m = m.lock().unwrap();
    if m.len() >= max && !m.contains_key(&k) {
        m.retain(|_, at| at.elapsed() < keep);
    }
    if m.len() >= max && !m.contains_key(&k) {
        if let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k) {
            m.remove(&oldest);
        }
    }
    m.insert(k, Instant::now());
}

/// The asker's places in the per-network counts; given back when the tunnel ends.
struct Place(Vec<(u8, u128)>);

impl Place {
    /// A place for one more tunnel from `ip`, if neither of its networks is full.
    fn take(ip: IpAddr) -> Option<Place> {
        let nets = networks(ip);
        let mut m = PER_NETWORK.lock().unwrap();
        if nets.iter().any(|(net, cap)| m.get(net).copied().unwrap_or(0) >= *cap) {
            return None;
        }
        for (net, _) in nets {
            *m.entry(net).or_default() += 1;
        }
        Some(Place(nets.iter().map(|(net, _)| *net).collect()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut m = PER_NETWORK.lock().unwrap();
        for net in &self.0 {
            if let Some(n) = m.get_mut(net) {
                *n -= 1;
                if *n == 0 {
                    m.remove(net);
                }
            }
        }
    }
}

/// This computer's own addresses, which a relay never tunnels to: every interface's address, the global IPv6 ones and the
/// public IPv4 address the DHT sees.
fn own_addresses(records: &crate::records::Records) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = if_addrs::get_if_addrs().unwrap_or_default().iter().map(|i| i.ip().to_canonical()).collect();
    out.extend(crate::reach::global_v6().into_iter().map(IpAddr::V6));
    if let Some(ip) = records.public_ip() {
        out.push(IpAddr::V4(ip));
    }
    out
}

/// Ports a relay tunnels to: 80, 443 and the unprivileged ones (1024 and up), never other well-known services.
fn port_allowed(port: u16) -> bool {
    port == 80 || port == 443 || port >= 1024
}

fn proven_recently(key: &[u8; 32], addr: SocketAddr) -> bool {
    noted(&PROVEN, &(*key, addr), PROVEN_FOR)
}

fn remember_proven(key: [u8; 32], addr: SocketAddr) {
    FAILED.lock().unwrap().remove(&(key, addr));
    note(&PROVEN, (key, addr), PROVEN_FOR, MAX_PROVEN);
}

fn failed_recently(key: &[u8; 32], addr: SocketAddr) -> bool {
    noted(&FAILED, &(*key, addr), FAILED_FOR)
}

fn remember_failed(key: [u8; 32], addr: SocketAddr) {
    note(&FAILED, (key, addr), FAILED_FOR, MAX_FAILED);
}

/// Asks the computer at `addr`, over the relay's own hidden TLS connection, to prove it holds site `key`'s secret key
/// (GET /_grove/proof for <id>.dec, signed over this connection's own secret).
async fn proves(key: [u8; 32], addr: SocketAddr) -> bool {
    let id = crate::keys::encode_id(&key);
    let ask = async {
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let config = Arc::new(crate::explore::hidden_client());
        let tls = tokio_rustls::TlsConnector::from(config).connect(rustls::pki_types::ServerName::IpAddress(addr.ip().into()), tcp).await.ok()?;
        let mut ekm = [0u8; 32];
        tls.get_ref().1.export_keying_material(&mut ekm, &crate::serve::proof_label(), None).ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.ok()?;
        tokio::spawn(conn);
        let req = Request::get("/_grove/proof").header("host", format!("{id}.dec")).header("user-agent", "Grove relay")
            .body(http_body_util::Empty::<bytes::Bytes>::new()).ok()?;
        let res = sender.send_request(req).await.ok()?;
        res.headers().get("x-grove-proof").and_then(|v| v.to_str().ok()).map(|p| crate::serve::check_proof(&key, &ekm, &id, p))
    };
    matches!(tokio::time::timeout(Duration::from_secs(5), ask).await, Ok(Some(true)))
}

/// The relay's side: POST /_grove/relay naming a site (x-grove-site), as an HTTP upgrade. The site's record is looked up
/// here; every one of its public addresses is asked at once to prove it holds the site's key, and the tunnel goes to the
/// first that proves it and answers.
pub async fn serve(hosting: Arc<crate::serve::Hosting>, mut req: Request<hyper::body::Incoming>, peer: IpAddr)
    -> Result<Response<Body>, hyper::Error> {
    let refuse = |code: StatusCode, why: &str| Ok(text(code, why));
    let (on, vpn) = hosting.settings.get().map(|s| { let s = s.lock().unwrap(); (s.relay_for_others, s.vpn) }).unwrap_or((false, false));
    let Some(records) = hosting.records.get().cloned() else { return refuse(StatusCode::SERVICE_UNAVAILABLE, "Not a relay.") };
    if !on {
        return refuse(StatusCode::FORBIDDEN, "This node does not relay.");
    }
    let site = req.headers().get("x-grove-site").and_then(|v| v.to_str().ok()).and_then(crate::keys::key_from);
    let Some(key) = site else { return refuse(StatusCode::BAD_REQUEST, "No site named.") };
    // Not too many requests from the asker's network this minute, and not too many tunnels from its networks at once.
    if !ask_allowed(peer) {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "Too many.");
    }
    let Some(place) = Place::take(peer) else { return refuse(StatusCode::TOO_MANY_REQUESTS, "Too many.") };
    if noted(&NO_RECORD, &key, FAILED_FOR) {
        return refuse(StatusCode::NOT_FOUND, "No such site.");
    }
    // Finding the record, the proofs and the connection, all within SETUP_TIME.
    let setup = async {
        let Ok(record) = records.resolve(key).await else {
            note(&NO_RECORD, key, FAILED_FOR, MAX_FAILED);
            return Err((StatusCode::NOT_FOUND, "No such site."));
        };
        if record.off || record.gone {
            return Err((StatusCode::NOT_FOUND, "That site is off."));
        }
        // Public addresses only, on allowed ports, never the asker's or this computer's own (nor IPv6 in VPN mode, which
        // most VPNs do not carry), and none that failed to prove itself for this site in the last minute.
        let own = own_addresses(&records);
        let peer = peer.to_canonical();
        let addrs: Vec<SocketAddr> = record.addrs.iter().copied().map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
            .filter(|a| {
                let ip = a.ip();
                // Tests on one computer (--allow-local) relay over loopback; never otherwise. The proof check still applies.
                let local_test = crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed);
                if local_test {
                    return crate::reach::is_global(ip) && (!vpn || ip.is_ipv4());
                }
                crate::reach::is_global(ip) && !ip.is_loopback() && !ip.is_unspecified() && ip != peer && !own.contains(&ip)
                    && port_allowed(a.port()) && (!vpn || ip.is_ipv4())
            })
            .filter(|a| !failed_recently(&key, *a))
            .take(4).collect();
        // Every address at once; the first one proven and connected wins (the rest are stopped when the set is dropped).
        let mut tries = tokio::task::JoinSet::new();
        for a in addrs {
            tries.spawn(async move {
                if !proven_recently(&key, a) {
                    if !proves(key, a).await {
                        remember_failed(key, a);
                        return None;
                    }
                    remember_proven(key, a);
                }
                tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(a)).await.ok()?.ok()
            });
        }
        while let Some(done) = tries.join_next().await {
            if let Ok(Some(tcp)) = done {
                return Ok(tcp);
            }
        }
        Err((StatusCode::BAD_GATEWAY, "The site's computer did not answer."))
    };
    let tcp = match tokio::time::timeout(SETUP_TIME, setup).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err((code, why))) => return refuse(code, why),
        Err(_) => return refuse(StatusCode::GATEWAY_TIMEOUT, "The site's computer did not answer in time."),
    };
    // Room for one more tunnel overall, taken only now that there is a proven connection to hand over.
    let Ok(permit) = TUNNELS.clone().try_acquire_owned() else { return refuse(StatusCode::SERVICE_UNAVAILABLE, "Busy.") };
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let (_permit, _place) = (permit, place);
        if let Ok(up) = upgrade.await {
            let up = hyper_util::rt::TokioIo::new(up);
            let _ = tokio::time::timeout(crate::serve::CONN_LIFETIME, tunnel(up, tcp)).await;
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "grove-relay")
        .body(boxed(http_body_util::Empty::<bytes::Bytes>::new()))
        .unwrap())
}

/// Bytes both ways between `a` and `b` until both sides finish, either fails, or nothing moves either way for IDLE.
async fn tunnel<A: AsyncRead + AsyncWrite, B: AsyncRead + AsyncWrite>(a: A, b: B) {
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let both = async { tokio::try_join!(pass(&mut ar, &mut bw, start, &last), pass(&mut br, &mut aw, start, &last)) };
    let idle = async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let quiet = start.elapsed().saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
            if quiet >= IDLE {
                break;
            }
        }
    };
    tokio::select! {
        _ = both => {}
        _ = idle => {}
    }
}

/// One direction: copies until the end, then closes the writing side; notes (in ms since `start`) when bytes last moved.
async fn pass<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W, start: Instant, last: &AtomicU64) -> std::io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
        last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

/// The visitor's side: a tunnel through `relay` to the computer of site `id` (whose record names `owner_ip` among its
/// addresses); then this node's own TLS 1.3 connection inside it, with its secret for the owner's proof. All of it within
/// THROUGH_TIME.
pub async fn through(relay: SocketAddr, id: &str, owner_ip: IpAddr)
    -> anyhow::Result<(tokio_rustls::client::TlsStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>, [u8; 32])> {
    use anyhow::Context;
    tokio::time::timeout(THROUGH_TIME, through_now(relay, id, owner_ip)).await.context("the relay took too long")?
}

async fn through_now(relay: SocketAddr, id: &str, owner_ip: IpAddr)
    -> anyhow::Result<(tokio_rustls::client::TlsStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>, [u8; 32])> {
    use anyhow::{Context, bail};
    let config = Arc::new(crate::explore::hidden_client());
    let tcp = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(relay)).await??;
    let tls = tokio_rustls::TlsConnector::from(config.clone()).connect(rustls::pki_types::ServerName::IpAddress(relay.ip().into()), tcp).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await?;
    tokio::spawn(conn.with_upgrades());
    let req = Request::post("/_grove/relay").header("host", "explore.dec").header("x-grove-site", id)
        .header("connection", "upgrade").header("upgrade", "grove-relay")
        .body(http_body_util::Empty::<bytes::Bytes>::new())?;
    let res = sender.send_request(req).await.context("the relay did not answer")?;
    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        bail!("the relay refused ({})", res.status());
    }
    let up = hyper::upgrade::on(res).await?;
    let inner = tokio_rustls::TlsConnector::from(config).connect(rustls::pki_types::ServerName::IpAddress(owner_ip.into()), hyper_util::rt::TokioIo::new(up)).await?;
    let mut ekm = [0u8; 32];
    inner.get_ref().1.export_keying_material(&mut ekm, &crate::serve::proof_label(), None)?;
    Ok((inner, ekm))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ports_and_networks() {
        assert!(super::port_allowed(443) && super::port_allowed(80) && super::port_allowed(8443));
        assert!(!super::port_allowed(22) && !super::port_allowed(25) && !super::port_allowed(0));
        let a = super::networks("203.0.113.5".parse().unwrap());
        let b = super::networks("203.0.200.5".parse().unwrap());
        assert_ne!(a[0].0, b[0].0, "another /24");
        assert_eq!(a[1].0, b[1].0, "the same /16");
        let c = super::networks("2001:db8:1:2::1".parse().unwrap());
        let d = super::networks("2001:db8:1:3::1".parse().unwrap());
        let e = super::networks("2001:db8:2:2::1".parse().unwrap());
        assert_eq!(c[0].0, d[0].0, "the same /48");
        assert_ne!(c[0].0, e[0].0, "another /48");
        assert_eq!(c[1].0, e[1].0, "the same /32");
        assert_ne!(c[0].0, c[1].0, "the /48 and /32 counts are apart");
        let f = super::networks("0.0.0.5".parse().unwrap());
        assert_ne!(f[0].0, f[1].0, "the /24 and /16 counts are apart");
    }

    #[test]
    fn asks_are_limited() {
        let ip = "198.51.100.7".parse().unwrap();
        for _ in 0..super::MAX_ASKS {
            assert!(super::ask_allowed(ip));
        }
        assert!(!super::ask_allowed("198.51.100.200".parse().unwrap()), "the same /24");
        assert!(super::ask_allowed("198.51.101.7".parse().unwrap()), "another /24");
    }
}

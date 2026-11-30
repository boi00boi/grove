//! The owner's side: this computer answers for its own sites only. One TLS listener; the visitor names the site by SNI
//! (<id>.dec) and gets a certificate made from that site's own key, so the visitor can check it reached the right owner.
//! A site is a folder (files) or a local backend (any server on 127.0.0.1: PHP, Node, Python...).

use crate::store::Site;
use crate::{Body, boxed, text};
use anyhow::Result;
use bytes::Bytes;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

/// Every site this computer hosts right now: their certificates (picked by the name a visitor asks for, SNI) and what they serve.
/// Changed live when the owner adds or removes a site.
#[derive(Debug, Default)]
pub struct Hosting {
    certs: std::sync::RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
    sites: std::sync::RwLock<HashMap<String, Site>>,
    /// (name, secret key, turned off) of each site, for publishing and punching.
    keys: std::sync::RwLock<Vec<(String, [u8; 32], bool)>>,
    /// Each served site's secret key by its id (for the proof a visitor checks).
    secrets: std::sync::RwLock<HashMap<String, [u8; 32]>>,
    /// Explore's list, which other nodes ask for (and add to) at <anything>.dec named "explore".
    pub explore: std::sync::OnceLock<Arc<crate::explore::Explore>>,
    /// For relaying (relay.rs): the DHT records, and the node's settings.
    pub records: std::sync::OnceLock<Arc<crate::records::Records>>,
    pub settings: std::sync::OnceLock<Arc<std::sync::Mutex<crate::store::NodeSettings>>>,
    /// The node's own certificate (from its random id), for "explore" when it has no site that is on.
    pub node_cert: std::sync::OnceLock<Arc<rustls::sign::CertifiedKey>>,
}

impl Hosting {
    /// Rebuild from the store: the identity's phrase and its sites.
    pub fn load(&self, store: &crate::store::Store) -> Result<()> {
        let (mut certs, mut sites, mut keys, mut secrets) = (HashMap::new(), HashMap::new(), Vec::new(), HashMap::new());
        if let Ok(phrase) = store.phrase() {
            for s in store.sites()? {
                // Restored from a backup whose folder is not on this computer: not served and not published until it has one.
                if s.dir.is_none() && s.backend.is_none() {
                    continue;
                }
                let secret = crate::keys::site_secret(&phrase, s.index)?;
                let id = crate::keys::encode_id(&crate::keys::public_key(&secret));
                keys.push((s.name.clone(), secret, s.off));
                // A site turned off is not served at all.
                if !s.off {
                    secrets.insert(id.clone(), secret);
                    certs.insert(id.clone(), certified(&id, &secret)?);
                    sites.insert(id, s);
                }
            }
        }
        *self.certs.write().unwrap() = certs;
        *self.sites.write().unwrap() = sites;
        *self.keys.write().unwrap() = keys;
        *self.secrets.write().unwrap() = secrets;
        Ok(())
    }

    pub fn secret(&self, id: &str) -> Option<[u8; 32]> {
        self.secrets.read().unwrap().get(id).copied()
    }

    pub fn site(&self, id: &str) -> Option<Site> {
        self.sites.read().unwrap().get(id).cloned()
    }

    /// The sites that are on: (name, secret key).
    pub fn keys(&self) -> Vec<(String, [u8; 32])> {
        self.keys.read().unwrap().iter().filter(|k| !k.2).map(|k| (k.0.clone(), k.1)).collect()
    }

    /// Every site, on or off: (name, secret key, off).
    pub fn all_keys(&self) -> Vec<(String, [u8; 32], bool)> {
        self.keys.read().unwrap().clone()
    }

    /// Any certificate of ours, for the "explore" name (its asker checks every key it gets in the DHT, not this certificate).
    fn any_cert(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.node_cert.get().cloned().or_else(|| self.certs.read().unwrap().values().next().cloned())
    }

    pub fn set_node_cert(&self, node_id: &[u8; 32]) -> Result<()> {
        let name: String = node_id[..6].iter().map(|b| format!("{b:02x}")).collect();
        let _ = self.node_cert.set(certified(&name, node_id)?);
        Ok(())
    }
}

#[derive(Debug)]
struct BySni(Arc<Hosting>);

impl rustls::server::ResolvesServerCert for BySni {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // No name (how nodes connect now, so observers cannot see which site): the node's own certificate; the site is named
        // inside, and proven by the proof header.
        let Some(name) = hello.server_name() else { return self.0.any_cert() };
        let id = name.strip_suffix(".dec").unwrap_or(name);
        if id == crate::explore::NAME {
            return self.0.any_cert();
        }
        self.0.certs.read().unwrap().get(id).cloned()
    }
}

fn certified(id: &str, secret: &[u8; 32]) -> Result<Arc<rustls::sign::CertifiedKey>> {
    let der = crate::keys::pkcs8(secret);
    let kp = rcgen::KeyPair::try_from(der.as_slice())?;
    let params = rcgen::CertificateParams::new(vec![format!("{id}.dec")])?;
    let cert = params.self_signed(&kp)?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(der);
    let signer = rustls::crypto::ring::sign::any_eddsa_type(&key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signer)))
}

pub fn tls_config(hosting: Arc<Hosting>, tls13_only: bool) -> Result<rustls::ServerConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()));
    let builder = if tls13_only { builder.with_protocol_versions(&[&rustls::version::TLS13])? } else { builder.with_safe_default_protocol_versions()? };
    let mut config = builder.with_no_client_auth().with_cert_resolver(Arc::new(BySni(hosting)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// At most this many connections at once; per home (IPv4 address, IPv6 /64) and per network (IPv4 /24, IPv6 /48); and no
/// connection lasts longer than 10 minutes (slow or idle connections cannot take the node's sites down).
const MAX_CONNS: usize = 1024;
const MAX_PER_HOME: usize = 16;
const MAX_PER_NETWORK: usize = 64;
pub const CONN_LIFETIME: std::time::Duration = std::time::Duration::from_secs(600);

/// Counts open connections per address; a guard frees its place when the connection ends.
#[derive(Default)]
pub struct Conns(std::sync::Mutex<HashMap<(u8, u128), usize>>);

pub struct ConnGuard(Arc<Conns>, [(u8, u128); 2], #[allow(dead_code)] tokio::sync::OwnedSemaphorePermit);

/// The home and the network a connection from `ip` counts against: IPv4 address and /24, IPv6 /64 and /48.
fn conn_keys(ip: std::net::IpAddr) -> [(u8, u128); 2] {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let n = u32::from(v4) as u128;
            [(4, n), (24, n >> 8)]
        }
        std::net::IpAddr::V6(v6) => {
            let n = u128::from(v6);
            [(64, n >> 64), (48, n >> 80)]
        }
    }
}

impl Conns {
    pub fn enter(self: &Arc<Self>, ip: std::net::IpAddr, all: &Arc<tokio::sync::Semaphore>) -> Option<ConnGuard> {
        let keys = conn_keys(ip);
        let local = crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) && ip.to_canonical().is_loopback();
        let permit = all.clone().try_acquire_owned().ok()?;
        let mut m = self.0.lock().unwrap();
        if !local && (m.get(&keys[0]).copied().unwrap_or(0) >= MAX_PER_HOME || m.get(&keys[1]).copied().unwrap_or(0) >= MAX_PER_NETWORK) {
            return None;
        }
        for k in keys {
            *m.entry(k).or_default() += 1;
        }
        Some(ConnGuard(self.clone(), keys, permit))
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut m = self.0.0.lock().unwrap();
        for k in self.1 {
            if let Some(n) = m.get_mut(&k) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&k);
                }
            }
        }
    }
}

/// HTTP/1.1 serving with a time limit on reading each request's head.
pub fn http1() -> hyper::server::conn::http1::Builder {
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(std::time::Duration::from_secs(15));
    b
}

pub async fn run(port: u16, config: rustls::ServerConfig, hosting: Arc<Hosting>) -> Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    // Both IPv6 and IPv4 (a dual-stack socket on Linux); IPv4 only where IPv6 is off.
    let listener = match TcpListener::bind(("::", port)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(("0.0.0.0", port)).await?,
    };
    let (all, conns) = (Arc::new(tokio::sync::Semaphore::new(MAX_CONNS)), Arc::new(Conns::default()));
    loop {
        // An error (no file handles left, say) is waited out; the listener never stops.
        let (tcp, from) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = from.ip().to_canonical();
        let Some(guard) = conns.enter(peer, &all) else { continue };
        let (acceptor, hosting) = (acceptor.clone(), hosting.clone());
        tokio::spawn(async move {
            let _guard = guard;
            let Ok(Ok(tls)) = tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp)).await else { return };
            let id = tls.get_ref().1.server_name().map(|n| n.trim_end_matches(".dec").to_string()).unwrap_or_default();
            if id.is_empty() {
                let mut ekm = [0u8; 32];
                if tls.get_ref().1.export_keying_material(&mut ekm, &proof_label(), None).is_err() {
                    return;
                }
                let explore = hosting.explore.get().cloned();
                let service = hyper::service::service_fn(move |req| answer_hidden(hosting.clone(), explore.clone(), ekm, req, peer));
                let _ = tokio::time::timeout(CONN_LIFETIME, http1().serve_connection(TokioIo::new(tls), service).with_upgrades()).await;
                return;
            }
            if id == crate::explore::NAME {
                if let Some(explore) = hosting.explore.get().cloned() {
                    let service = hyper::service::service_fn(move |req| crate::explore::answer(explore.clone(), req, peer));
                    let _ = tokio::time::timeout(CONN_LIFETIME, http1().serve_connection(TokioIo::new(tls), service).with_upgrades()).await;
                }
                return;
            }
            if hosting.site(&id).is_none() {
                return;
            }
            let service = hyper::service::service_fn(move |req| answer_live(hosting.clone(), id.clone(), req, peer));
            let _ = tokio::time::timeout(CONN_LIFETIME, http1().serve_connection(TokioIo::new(tls), service).with_upgrades()).await;
        });
    }
}

/// What the owner signs to prove it holds a site's key, over this one connection's own secret (TLS exporter): nobody in
/// the middle can pass it on, since their connection's secret would differ.
pub fn proof_label() -> Vec<u8> {
    crate::net::tag("site proof")
}

fn proof_message(ekm: &[u8; 32], id: &str) -> Vec<u8> {
    let mut m = crate::net::tag("proof");
    m.extend_from_slice(ekm);
    m.extend_from_slice(id.as_bytes());
    m
}

pub fn proof(secret: &[u8; 32], ekm: &[u8; 32], id: &str) -> String {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(secret).sign(&proof_message(ekm, id)).to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn check_proof(key: &[u8; 32], ekm: &[u8; 32], id: &str, header: &str) -> bool {
    let bytes: Vec<u8> = (0..header.len() / 2).filter_map(|i| u8::from_str_radix(header.get(2 * i..2 * i + 2)?, 16).ok()).collect();
    let (Ok(vk), Ok(sig)) = (ed25519_dalek::VerifyingKey::from_bytes(key), ed25519_dalek::Signature::from_slice(&bytes)) else { return false };
    vk.verify_strict(&proof_message(ekm, id), &sig).is_ok()
}

/// A connection with no name: Explore's paths go to Explore; anything else names its site in Host, and every answer carries
/// the owner's proof for that site over this connection.
pub async fn answer_hidden(hosting: Arc<Hosting>, explore: Option<Arc<crate::explore::Explore>>, ekm: [u8; 32],
    req: Request<hyper::body::Incoming>, peer: std::net::IpAddr) -> Result<Response<Body>, hyper::Error> {
    if req.uri().path() == "/_grove/relay" {
        return crate::relay::serve(hosting, req, peer).await;
    }
    // The visitor's probe before it sends anything of the browser's: only the owner's proof for this connection, never
    // passed to the site.
    if req.uri().path() == "/_grove/proof" {
        if req.method() != hyper::Method::GET && req.method() != hyper::Method::HEAD {
            return Ok(text(StatusCode::METHOD_NOT_ALLOWED, "Only GET or HEAD."));
        }
        let id = site_of_host(&req);
        let Some(secret) = hosting.secret(&id) else {
            return Ok(text(StatusCode::SERVICE_UNAVAILABLE, "Its owner has turned this site off for now."));
        };
        let mut r = Response::builder().status(StatusCode::NO_CONTENT);
        if let Ok(v) = hyper::header::HeaderValue::from_str(&proof(&secret, &ekm, &id)) {
            r = r.header("x-grove-proof", v);
        }
        return Ok(r.body(boxed(http_body_util::Empty::<Bytes>::new())).unwrap());
    }
    if req.uri().path().starts_with("/_grove/") {
        return match explore {
            Some(ex) => crate::explore::answer(ex, req, peer).await,
            None => Ok(text(StatusCode::NOT_FOUND, "Not found.")),
        };
    }
    let id = site_of_host(&req);
    let Some(secret) = hosting.secret(&id) else {
        return Ok(text(StatusCode::SERVICE_UNAVAILABLE, "Its owner has turned this site off for now."));
    };
    let mut r = answer_live(hosting, id.clone(), req, peer).await?;
    if let Ok(v) = proof(&secret, &ekm, &id).parse() {
        r.headers_mut().insert("x-grove-proof", v);
    }
    Ok(r)
}

/// The site a request names in its Host header (its key, with or without .dec or .d).
fn site_of_host(req: &Request<hyper::body::Incoming>) -> String {
    let host = req.headers().get("host").and_then(|h| h.to_str().ok()).unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase();
    host.strip_suffix(".dec").or_else(|| host.strip_suffix(".d")).unwrap_or(&host).to_string()
}

/// Answers with the site as it is now: a connection opened before its owner turned it off (or removed it) gets nothing more.
pub async fn answer_live(hosting: Arc<Hosting>, id: String, req: Request<hyper::body::Incoming>, peer: std::net::IpAddr) -> Result<Response<Body>, hyper::Error> {
    match hosting.site(&id) {
        Some(site) => answer(site, req, peer).await,
        None => Ok(text(StatusCode::SERVICE_UNAVAILABLE, "Its owner has turned this site off for now.")),
    }
}

pub async fn answer(site: Site, req: Request<hyper::body::Incoming>, peer: std::net::IpAddr) -> Result<Response<Body>, hyper::Error> {
    if let Some(backend) = &site.backend {
        return Ok(match to_backend(backend, req, peer).await {
            Ok(r) => r,
            Err(e) => {
                // The reason stays on this computer; the visitor gets a plain message.
                println!("The backend {backend} did not answer: {e:#}");
                text(StatusCode::BAD_GATEWAY, "This site's server is not answering right now.")
            }
        });
    }
    let Some(dir) = &site.dir else { return Ok(text(StatusCode::NOT_FOUND, "This site has nothing to serve.")) };
    Ok(file(dir, req.uri().path()).await)
}

/// Every request goes to the site's own backend on this computer, as if it had been opened there directly: the backend's own
/// host name (servers that pick a site by name need it), its base path (http://host:port/panel/ serves the site from /panel/),
/// Origin and Referer as the backend's own; the name the visitor used goes along in X-Forwarded-Host and X-Forwarded-Proto.
/// Redirects to the backend's own address and cookies tied to its host name come back pointing at the visitor's name.
/// A WebSocket (or any other upgrade) the backend accepts is joined to the visitor's connection, bytes both ways.
async fn to_backend(backend: &str, mut req: Request<hyper::body::Incoming>, peer: std::net::IpAddr) -> Result<Response<Body>> {
    let base: hyper::Uri = backend.parse()?;
    let host = base.host().unwrap_or("127.0.0.1").to_string();
    let port = base.port_u16().unwrap_or(80);
    let authority = base.authority().map(|a| a.as_str().to_string()).unwrap_or_else(|| format!("{host}:{port}"));
    let origin = format!("http://{authority}");
    let base_raw = base.path().to_string();
    let base_path = base_raw.trim_end_matches('/').to_string();
    // The backend must be on this computer: its name is looked up now, every address it gives must be a loopback one,
    // and the connection goes to the address checked (so the name cannot change in between).
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((bare, port)).await?.collect();
    if addrs.is_empty() || !addrs.iter().all(|a| a.ip().to_canonical().is_loopback()) {
        anyhow::bail!("the backend {host} is not on this computer");
    }
    let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(conn.with_upgrades());
    // The visitor's side of an upgrade, used only if the backend agrees to one (101).
    let visitor_up = hyper::upgrade::on(&mut req);
    let (mut parts, body) = req.into_parts();
    // The name and scheme the visitor used (from their gateway), checked to be one of ours.
    let header = |h: &hyper::HeaderMap, k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let visitor_host = header(&parts.headers, "x-forwarded-host").to_ascii_lowercase();
    let visitor_host = if crate::keys::ending_of(&visitor_host).is_some()
        && visitor_host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') { visitor_host } else { String::new() };
    let proto = if header(&parts.headers, "x-forwarded-proto") == "https" { "https" } else { "http" };
    let visitor_origin = if visitor_host.is_empty() { String::new() } else { format!("{proto}://{visitor_host}") };
    let path = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    // The site's front page is the backend's address exactly as given (with or without its last /).
    let path = if base_path.is_empty() || path == base_path || path.starts_with(&format!("{base_path}/")) || path.starts_with(&format!("{base_path}?")) {
        path
    } else if path == "/" || path.starts_with("/?") {
        format!("{base_raw}{}", &path[1..])
    } else {
        format!("{base_path}{path}")
    };
    parts.uri = path.parse()?;
    let h = &mut parts.headers;
    // What the visitor says about addresses is not passed on; the backend learns the visitor's real address.
    for k in ["x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-host", "true-client-ip", "x-client-ip", "cf-connecting-ip"] {
        h.remove(k);
    }
    h.insert("x-forwarded-for", peer.to_string().parse()?);
    h.insert("host", authority.parse()?);
    for k in ["origin", "referer"] {
        let v = header(h, k);
        if !visitor_origin.is_empty() && v.starts_with(&visitor_origin) {
            h.insert(k, format!("{origin}{}", &v[visitor_origin.len()..]).parse()?);
        }
    }
    if !visitor_host.is_empty() {
        h.insert("x-forwarded-host", visitor_host.parse()?);
    }
    h.insert("x-forwarded-proto", proto.parse()?);
    let mut res = sender.send_request(Request::from_parts(parts, body)).await?;
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        // The backend took the upgrade: once the visitor has it too, bytes go both ways between them until either ends.
        let backend_up = hyper::upgrade::on(&mut res);
        tokio::spawn(async move {
            let (Ok(v), Ok(b)) = tokio::join!(visitor_up, backend_up) else { return };
            let (mut v, mut b) = (TokioIo::new(v), TokioIo::new(b));
            let _ = tokio::time::timeout(CONN_LIFETIME, tokio::io::copy_bidirectional(&mut v, &mut b)).await;
        });
    }
    let (mut parts, body) = res.into_parts();
    // Headers about the backend's own connection stay there (a backend that closes each connection must not close the
    // visitor's).
    if parts.status != StatusCode::SWITCHING_PROTOCOLS {
        for h in ["connection", "keep-alive", "proxy-connection"] {
            parts.headers.remove(h);
        }
    }
    // A redirect to the backend's own address goes to the same place on the visitor's name.
    if let Some(loc) = parts.headers.get("location").and_then(|v| v.to_str().ok()).map(str::to_string) {
        if let Some(rest) = loc.strip_prefix(&origin) {
            let rest = if rest.is_empty() { "/" } else { rest };
            parts.headers.insert("location", rest.parse()?);
        }
    }
    // Cookies tied to the backend's host name would never come back from the visitor's name.
    let cookies: Vec<String> = parts.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).map(|c| {
        c.split(';').filter(|p| !p.trim().to_ascii_lowercase().starts_with("domain=")).collect::<Vec<_>>().join(";")
    }).collect();
    if !cookies.is_empty() {
        parts.headers.remove("set-cookie");
        for c in cookies {
            parts.headers.append("set-cookie", c.parse()?);
        }
    }
    Ok(Response::from_parts(parts, boxed(body)))
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" | "md" => "text/plain; charset=utf-8",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// A file of the site's folder; a folder answers with its index.html, as every web server does. Never outside the folder
/// (links pointing out of it included), and never a hidden file (.git, .env…).
async fn file(dir: &Path, url_path: &str) -> Response<Body> {
    let mut path = PathBuf::from(dir);
    let decoded = percent_decode(url_path);
    for part in Path::new(&decoded).components() {
        match part {
            Component::Normal(p) if p.to_string_lossy().starts_with('.') && p != ".well-known" => return text(StatusCode::NOT_FOUND, "Not found."),
            Component::Normal(p) => path.push(p),
            Component::RootDir | Component::CurDir => {}
            _ => return text(StatusCode::NOT_FOUND, "Not found."),
        }
    }
    if path.is_dir() {
        path.push("index.html");
    }
    let real = match (std::fs::canonicalize(&path), std::fs::canonicalize(dir)) {
        (Ok(real), Ok(root)) if real.starts_with(&root) => {
            // A link inside the folder that leads to a hidden file or folder (.git, .env…) is not served either.
            let hidden = real.strip_prefix(&root).map(|rest| rest.components().any(|c| matches!(c,
                Component::Normal(p) if p.to_string_lossy().starts_with('.') && p != ".well-known"))).unwrap_or(true);
            if hidden {
                return text(StatusCode::NOT_FOUND, "Not found.");
            }
            real
        }
        _ => return text(StatusCode::NOT_FOUND, "Not found."),
    };
    // Only a regular file is served (never a pipe, device or socket, which could hang or never end); its length comes from
    // the same look.
    let len = match tokio::fs::metadata(&real).await {
        Ok(m) if m.is_file() => m.len(),
        _ => return text(StatusCode::NOT_FOUND, "Not found."),
    };
    // Sent from the disk as it is read (a large file is never held in memory whole).
    match tokio::fs::File::open(&real).await {
        Ok(f) => {
            Response::builder()
                .header("content-type", content_type(&path))
                .header("content-length", len)
                .body(boxed(FileBody { file: f, left: len }))
                .unwrap()
        }
        Err(_) => text(StatusCode::NOT_FOUND, "Not found."),
    }
}

/// A file's bytes, 64 KB at a time.
struct FileBody {
    file: tokio::fs::File,
    left: u64,
}

impl hyper::body::Body for FileBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
        -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        use tokio::io::AsyncRead;
        if self.left == 0 {
            return std::task::Poll::Ready(None);
        }
        let mut buf = vec![0u8; 65536.min(self.left as usize)];
        let mut rb = tokio::io::ReadBuf::new(&mut buf);
        match std::pin::Pin::new(&mut self.file).poll_read(cx, &mut rb) {
            std::task::Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return std::task::Poll::Ready(None);
                }
                self.left -= n as u64;
                buf.truncate(n);
                std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from(buf)))))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(Err(e))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.left == 0
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn conn_networks() {
        let a = super::conn_keys("2001:db8:1:2::1".parse().unwrap());
        let b = super::conn_keys("2001:db8:1:3::1".parse().unwrap());
        let c = super::conn_keys("2001:db8:2:2::1".parse().unwrap());
        assert_ne!(a[0], b[0], "another /64");
        assert_eq!(a[1], b[1], "the same /48");
        assert_ne!(a[1], c[1], "another /48");
    }

    #[test]
    fn decodes_paths_safely() {
        assert_eq!(super::percent_decode("/a%20b"), "/a b");
        assert_eq!(super::percent_decode("/%aé"), "/%aé");
        assert_eq!(super::percent_decode("/end%4"), "/end%4");
        assert_eq!(super::percent_decode("/x%41"), "/xA");
    }
}

#[cfg(test)]
mod proof_tests {
    /// The owner's proof holds only for its own key, this connection's secret and this site.
    #[test]
    fn proof_is_bound() {
        let secret = [5u8; 32];
        let key = crate::keys::public_key(&secret);
        let id = crate::keys::encode_id(&key);
        let ekm = [1u8; 32];
        let p = super::proof(&secret, &ekm, &id);
        assert!(super::check_proof(&key, &ekm, &id, &p));
        assert!(!super::check_proof(&key, &[2u8; 32], &id, &p), "another connection");
        assert!(!super::check_proof(&crate::keys::public_key(&[6u8; 32]), &ekm, &id, &p), "another key");
        assert!(!super::check_proof(&key, &ekm, "other", &p), "another site");
    }
}

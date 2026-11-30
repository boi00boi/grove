//! The visitor's side: a local gateway on this computer only (127.0.0.1). It opens a site by its key (or an alias the user
//! saved) and connects straight to the owner's computer, checking that the computer proves the site's key. Two forms:
//!  - http://<id or alias>.localhost:7777/ in any browser (each site its own origin), and
//!  - http://<id or alias>.dec/ through the gateway as an HTTP proxy (how Grove itself will open sites).
//! http://localhost:7777/ is the start page: this computer's sites and the saved aliases.

use crate::records::Records;
use crate::store::Store;
use crate::{Body, boxed, text};
use anyhow::{Context, Result, bail};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct Gateway {
    pub records: Arc<Records>,
    pub store: Arc<Store>,
    pub port: u16,
    pub dialer: Arc<crate::quic::Dialer>,
    /// Testing only: skip direct connections and always punch.
    pub force_punch: bool,
    pub hosting: Arc<crate::serve::Hosting>,
    pub status: Arc<crate::status::Status>,
    /// Wakes the publisher when sites change.
    pub republish: Arc<tokio::sync::Notify>,
    /// The window's key to this node's API (api-token in the node's folder); web pages cannot send it.
    pub token: String,
    /// Whether the gateway also answers on port 80 (http://<name>.dec/ with no port).
    pub port80: std::sync::atomic::AtomicBool,
    /// Why port 80 could not be opened, for the window.
    pub port80_why: std::sync::Mutex<String>,
    /// Whether http://<name>.dec/ reaches this node right now, and which program answers on port 80 (nginx, Apache…).
    pub dec_check: std::sync::Mutex<(bool, String)>,
    /// The .dec-only authority for https://<name>.dec/, and whether port 443 is ours and answers (or why not).
    pub ca: Arc<crate::https::LocalCa>,
    pub https: std::sync::Mutex<(bool, bool, String)>,
    /// 443, or another port for testing without root.
    pub https_port: u16,
    /// The node's settings (publishing), and a nudge to publish at once.
    pub settings: Arc<std::sync::Mutex<crate::store::NodeSettings>>,
    pub publish_now: Arc<tokio::sync::Notify>,
    pub node_port: u16,
    pub explore: Arc<crate::explore::Explore>,
    /// The search index's places and the nodes found at each (kept 10 minutes).
    /// Whether Tor's SOCKS port answers on this computer (checked every 10 s).
    pub tor_running: std::sync::atomic::AtomicBool,
    /// Grove nodes found (holding the search index), for the window.
    pub peers: std::sync::atomic::AtomicU64,
    pub peer_cache: Arc<std::sync::Mutex<std::collections::HashMap<String, (u64, Vec<std::net::SocketAddrV4>)>>>,
}

/// Anything an HTTP/1.1 connection can run over: TLS on TCP, or one QUIC stream.
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// The secret of a QUIC connection, for the owner's proof.
fn quic_ekm(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, &crate::serve::proof_label(), b"").map_err(|_| anyhow::anyhow!("the connection has no secret"))?;
    Ok(ekm)
}

async fn listen(g: Arc<Gateway>, listener: TcpListener, secure: bool, api: bool) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        let g = g.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req| {
                let g = g.clone();
                async move { Ok::<_, hyper::Error>(g.handle(req, secure, api).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await;
        });
    }
}

/// Every 10 s: does port 80 of this computer answer http://<name>.dec/ with this node (directly, or forwarded by a web server),
/// and which program answers there (its Server header)?
/// The modes other parts read without the settings at hand: VPN mode (IPv4 only for pictures, no IPv6 hole punch) and
/// private visits (no pictures from the ordinary web).
pub fn apply_modes(s: &crate::store::NodeSettings) {
    use std::sync::atomic::Ordering::Relaxed;
    crate::explore::WEB_V4_ONLY.store(s.vpn, Relaxed);
    crate::explore::NO_WEB.store(s.tor_visits || s.relay_visits, Relaxed);
    crate::quic::VPN.store(s.vpn, Relaxed);
}

async fn check_dec(g: Arc<Gateway>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let modes = g.settings.lock().unwrap().clone();
        apply_modes(&modes);
        let probe = async {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", 80)).await.ok()?;
            s.write_all(b"GET /_grove/ping HTTP/1.0\r\nHost: check.d\r\n\r\n").await.ok()?;
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.ok()?;
            let raw = String::from_utf8_lossy(&raw).to_string();
            let server = raw.lines().find_map(|l| l.strip_prefix("Server: ").or_else(|| l.strip_prefix("server: ")))
                .map(|v| v.split(['/', ' ']).next().unwrap_or("").to_string()).unwrap_or_default();
            Some((raw.ends_with("grove-node"), server))
        };
        let found = tokio::time::timeout(std::time::Duration::from_secs(3), probe).await.ok().flatten().unwrap_or((false, String::new()));
        // https://check.dec/ on port 443, trusting only our own authority.
        let tls = async {
            let config = g.ca.client_config().ok()?;
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", g.https_port)).await.ok()?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let mut s = connector.connect(ServerName::try_from("check.d").ok()?, tcp).await.ok()?;
            s.write_all(b"GET /_grove/ping HTTP/1.0\r\nHost: check.d\r\n\r\n").await.ok()?;
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw).await;
            Some(String::from_utf8_lossy(&raw).ends_with("grove-node"))
        };
        let works = tokio::time::timeout(std::time::Duration::from_secs(3), tls).await.ok().flatten().unwrap_or(false);
        let tor = crate::tor::socks().await.is_some();
        if g.tor_running.swap(tor, std::sync::atomic::Ordering::Relaxed) != tor {
            g.status.bump();
        }
        let changed = {
            let mut d = g.dec_check.lock().unwrap();
            let mut h = g.https.lock().unwrap();
            let changed = *d != found || h.1 != works;
            *d = found;
            h.1 = works;
            changed
        };
        if changed {
            g.status.bump();
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

pub async fn run(g: Arc<Gateway>) -> Result<()> {
    tokio::spawn(check_dec(g.clone()));
    tokio::spawn(explore_loop(g.clone()));
    let listener = TcpListener::bind(("127.0.0.1", g.port)).await?;
    // Port 80 too, when this computer allows it (`grove-node setup-dec`), so http://<name>.dec/ needs no port.
    match TcpListener::bind(("127.0.0.1", 80)).await {
        Ok(l80) => {
            g.port80.store(true, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(listen(g.clone(), l80, false, false));
        }
        Err(e) => {
            let why = if e.kind() == std::io::ErrorKind::AddrInUse {
                "Port 80 is already used by another program on this computer (a web server such as nginx or Apache).".to_string()
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                "This program may not use port 80 yet (set up .dec names first).".to_string()
            } else {
                format!("Port 80 could not be opened: {e}")
            };
            *g.port80_why.lock().unwrap() = why;
        }
    }
    // Port 443 for https://<name>.dec/ (the same permission as port 80).
    match (TcpListener::bind(("127.0.0.1", g.https_port)).await, g.ca.server_config()) {
        (Ok(l443), Ok(config)) => {
            g.https.lock().unwrap().0 = true;
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let g2 = g.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = l443.accept().await else { continue };
                    let (g, acceptor) = (g2.clone(), acceptor.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return };
                        let service = hyper::service::service_fn(move |req| {
                            let g = g.clone();
                            async move { Ok::<_, hyper::Error>(g.handle(req, true, false).await) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), service).await;
                    });
                }
            });
        }
        (Err(e), _) => {
            g.https.lock().unwrap().2 = if e.kind() == std::io::ErrorKind::AddrInUse {
                "Port 443 is already used by another program on this computer.".into()
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                "This program may not use port 443 yet.".into()
            } else {
                format!("Port 443 could not be opened: {e}")
            };
        }
        (_, Err(e)) => g.https.lock().unwrap().2 = format!("The .dec authority could not be used: {e}"),
    }
    // The sites only, with no API, on the next port: where nginx or Apache forward .d and .dec (setup-dec --forward).
    // Held by this node or the node does not start: another program there would receive what the web server forwards.
    if let Some(p) = g.port.checked_add(1) {
        match TcpListener::bind(("127.0.0.1", p)).await {
            Ok(l) => { tokio::spawn(listen(g.clone(), l, false, false)); }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => bail!("another program holds 127.0.0.1:{p} (the gateway's port + 1)"),
            Err(_) => {}
        }
    }
    // Also on ::1, so no other program can take that address for browsers that try it first (refused to start if taken).
    match TcpListener::bind(("::1", g.port)).await {
        Ok(l6) => { tokio::spawn(listen(g.clone(), l6, false, true)); }
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => bail!("another program holds [::1]:{} (the gateway's port)", g.port),
        Err(_) => {}
    }
    listen(g, listener, false, true).await;
    Ok(())
}

/// A site's name and what it serves (a folder or a server address), checked, from the window's form.
fn site_fields(str_of: &dyn Fn(&str) -> Option<String>) -> Result<(String, Option<std::path::PathBuf>, Option<String>)> {
    let name = str_of("name").ok_or_else(|| anyhow::anyhow!("Give the site a name."))?;
    if name.chars().count() > 40 {
        bail!("A site name has at most 40 characters.");
    }
    let dir = str_of("dir").map(std::path::PathBuf::from);
    let backend = str_of("backend");
    if dir.is_some() == backend.is_some() {
        bail!("Choose a folder or a server address.");
    }
    if let Some(b) = &backend {
        let uri: hyper::Uri = b.parse().map_err(|_| anyhow::anyhow!("The server address is not valid (e.g. http://127.0.0.1:8000)."))?;
        if uri.scheme_str() != Some("http") || uri.host().is_none() {
            bail!("The server address starts with http:// (e.g. http://127.0.0.1:8000).");
        }
    }
    Ok((name, dir, backend))
}

/// An alias (name.d or name.dec) and its key, checked.
fn alias_fields(str_of: &dyn Fn(&str) -> Option<String>) -> Result<(String, String)> {
    let alias = str_of("alias").unwrap_or_default().to_ascii_lowercase();
    let key = crate::keys::key_from(&str_of("key").unwrap_or_default())
        .map(|k| crate::keys::encode_id(&k))
        .ok_or_else(|| anyhow::anyhow!("That is not a site key (52 letters and digits)."))?;
    let Some(ending) = crate::keys::ending_of(&alias) else { bail!("An alias ends in .d or .dec, like blog.d.") };
    let name = &alias[..alias.len() - ending.len() - 1];
    if name.is_empty() || name.len() > 40 || name.len() == 52
        || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        bail!("An alias name uses a to z, 0 to 9 and -, up to 40 characters, then .d or .dec.");
    }
    Ok((alias, key))
}

/// Explore runs all the time: every 10 seconds while the window's Live switch is on, else every 2 minutes, and at once when
/// another node tells this one of new sites.
async fn explore_loop(g: Arc<Gateway>) {
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    loop {
        g.explore_round().await;
        let wait = if g.explore.live.load(std::sync::atomic::Ordering::Relaxed) { 10 } else { 120 };
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
            _ = g.explore.wake.notified() => {}
        }
    }
}

fn json(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    let mut r = text(status, &value.to_string());
    r.headers_mut().insert("content-type", "application/json".parse().unwrap());
    r
}

impl Gateway {
    async fn handle(&self, req: Request<hyper::body::Incoming>, secure: bool, api: bool) -> Response<Body> {
        // The site's label: from an absolute URL (proxy form) or from the Host header.
        let host = req.uri().host().map(str::to_string)
            .or_else(|| req.headers().get("host").and_then(|h| h.to_str().ok()).map(|h| match h.strip_prefix('[') {
                // [::1]:7777 → [::1]
                Some(rest) => format!("[{}]", rest.split(']').next().unwrap_or("")),
                None => h.split(':').next().unwrap_or("").to_string(),
            }))
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // The node's own check that http://<name>.dec/ reaches it (see check_dec).
        // Only the node's own check asks this (no browser headers), so no web page can tell that Grove runs here.
        if req.uri().path() == "/_grove/ping" && host == "check.d"
            && ["sec-fetch-site", "origin", "referer", "user-agent"].iter().all(|k| req.headers().get(*k).is_none()) {
            return text(StatusCode::OK, "grove-node");
        }
        // <name>.d, <name>.dec, or <name>.localhost (any browser, with the gateway's port).
        let label = host.strip_suffix(".localhost").or_else(|| crate::keys::ending_of(&host).map(|_| host.as_str()));
        let Some(label) = label else {
            // The API and the start page answer only to this computer's own names (a page that rebinds its own name to
            // 127.0.0.1 gets nothing).
            if !matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]" | "") {
                return text(StatusCode::NOT_FOUND, "Not found.");
            }
            // The window's API only on the gateway's own port (never on 80 or 443).
            if req.uri().path().starts_with("/_api/") {
                return if api { self.api(req).await } else { text(StatusCode::NOT_FOUND, "Not found.") };
            }
            return self.start_page();
        };
        // An ordinary web page cannot make this node connect to a site (which would show this computer's address to whoever
        // runs it): a request from another web site is allowed only when the browser goes there (a link, a typed address),
        // or when it comes from a Grove site.
        let h = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        let host_of = |v: &str| v.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("").to_string();
        let grove = |from: &str| from.ends_with(".localhost") || from == "localhost" || crate::keys::ending_of(from).is_some();
        let named = { let o = h("origin"); if o.is_empty() || o == "null" { h("referer") } else { o } };
        // Older browsers send no Sec-Fetch-*: an Origin or Referer from the ordinary web counts the same.
        let cross = match h("sec-fetch-site").as_str() {
            "cross-site" => !grove(&host_of(&named)) || named.is_empty(),
            "" => !named.is_empty() && !grove(&host_of(&named)),
            _ => false,
        };
        // Only a whole page the person goes to (a link, a typed address); never a picture, script or frame inside another
        // web site's page.
        // A form another web site posts to a Grove site (a cross-site request forgery) is refused too: from elsewhere, only GET.
        let reads = matches!(*req.method(), hyper::Method::GET | hyper::Method::HEAD);
        if cross && !(h("sec-fetch-mode") == "navigate" && h("sec-fetch-dest") == "document" && reads) {
            return text(StatusCode::FORBIDDEN, "Grove sites cannot be loaded from other web sites.");
        }
        // <anything>.localhost opens as <site key>.localhost: browsers keep cookies and storage per name, and every name under
        // .d.localhost would count as one site to them; by key, each site has its own, and a name that later points to
        // another site never hands it the first one's storage.
        if let Some(name) = host.strip_suffix(".localhost") {
            let is_key = !name.contains('.') && crate::keys::decode_id(name).is_some_and(|k| crate::keys::encode_id(&k) == name);
            if !is_key {
                return match self.key_of(name).await {
                    Ok(key) => {
                        let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
                        let to = format!("http://{}.localhost:{}{path}", crate::keys::encode_id(&key), self.port);
                        let mut r = text(StatusCode::TEMPORARY_REDIRECT, "");
                        if let Ok(v) = to.parse() {
                            r.headers_mut().insert("location", v);
                        }
                        r
                    }
                    Err(e) => text(StatusCode::BAD_GATEWAY, &format!("Grove could not open {name}: {e:#}")),
                };
            }
        }
        // A name (blog.d) that has ever opened another site than now: the browser keeps cookies and storage by name, so what
        // the earlier site stored there must never reach the new one. Such a name opens by the site's own key from then on
        // (<key>.d, its own storage). Names that never changed keep their address.
        if !host.ends_with(".localhost") {
            if let Ok(key) = self.key_of(label).await {
                let id = crate::keys::encode_id(&key);
                if self.name_moved(&host, &id) && host != format!("{id}.d") && host != format!("{id}.dec") {
                    let ending = if host.ends_with(".dec") { "dec" } else { "d" };
                    let port = req.headers().get("host").and_then(|v| v.to_str().ok())
                        .and_then(|h| h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(_, p)| format!(":{p}")))
                        .unwrap_or_default();
                    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
                    let mut r = text(StatusCode::TEMPORARY_REDIRECT, "");
                    if let Ok(v) = format!("{}://{id}.{ending}{port}{path}", if secure { "https" } else { "http" }).parse() {
                        r.headers_mut().insert("location", v);
                    }
                    return r;
                }
            }
        }
        match self.fetch(label, req, if secure { "https" } else { "http" }).await {
            Ok(r) => r,
            Err(e) => text(StatusCode::BAD_GATEWAY, &format!("Grove could not open {label}: {e:#}")),
        }
    }

    /// Whether the name `host` (blog.d) has ever opened another site than `id`; remembered for good in names-seen.json
    /// (at most 5,000 names; when full, names that never moved make room, so a moved name is never forgotten).
    fn name_moved(&self, host: &str, id: &str) -> bool {
        static SEEN: std::sync::Mutex<Option<std::collections::HashMap<String, (String, bool)>>> = std::sync::Mutex::new(None);
        let file = self.store.home.join("names-seen.json");
        let mut seen = SEEN.lock().unwrap();
        let map = seen.get_or_insert_with(|| std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default());
        let moved = match map.get(host) {
            Some((before, moved)) if before == id => return *moved,
            Some(_) => true,
            None => false,
        };
        if map.len() >= 5000 {
            let calm: Vec<String> = map.iter().filter(|(_, (_, m))| !m).map(|(k, _)| k.clone()).take(500).collect();
            for k in calm {
                map.remove(&k);
            }
        }
        map.insert(host.to_string(), (id.to_string(), moved));
        let _ = std::fs::write(&file, serde_json::to_vec(&*map).unwrap_or_default());
        moved
    }

    /// The window's API (this computer only, with the token). Answers JSON; errors as {"error": "..."}.
    async fn api(&self, req: Request<hyper::body::Incoming>) -> Response<Body> {
        // The window's check that it talks to this node, before it sends the token: only the node knows the token, so only it
        // can answer sha256(token, nonce).
        if req.uri().path() == "/_api/hello" {
            use sha2::{Digest, Sha256};
            let nonce = req.headers().get("x-grove-nonce").and_then(|v| v.to_str().ok()).unwrap_or("");
            if nonce.len() < 16 {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "No nonce."}));
            }
            let proof: String = Sha256::digest(format!("grove-node hello {}{nonce}", self.token)).iter().map(|b| format!("{b:02x}")).collect();
            return json(StatusCode::OK, serde_json::json!({"proof": proof}));
        }
        let given = req.headers().get("x-grove-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        // Compared in constant time (its length is fixed).
        let same = given.len() == self.token.len() && given.bytes().zip(self.token.bytes()).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        if given.is_empty() || !same {
            return json(StatusCode::FORBIDDEN, serde_json::json!({"error": "Not allowed."}));
        }
        let (method, path) = (req.method().clone(), req.uri().path().to_string());
        let req_query = req.uri().query().unwrap_or("").to_string();
        let body: serde_json::Value = if method == hyper::Method::POST {
            use http_body_util::BodyExt;
            match http_body_util::Limited::new(req.into_body(), 65536).collect().await {
                Ok(b) => serde_json::from_slice(&b.to_bytes()).unwrap_or(serde_json::Value::Null),
                Err(_) => return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "The request is too large."})),
            }
        } else {
            serde_json::Value::Null
        };
        let str_of = |k: &str| body.get(k).and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let done = |r: Result<serde_json::Value>| match r {
            Ok(v) => json(StatusCode::OK, v),
            Err(e) => json(StatusCode::UNPROCESSABLE_ENTITY, serde_json::json!({"error": format!("{e:#}")})),
        };
        match (method.as_str(), path.as_str()) {
            ("GET", "/_api/status") => done(self.api_status()),
            ("GET", "/_api/identity") => done(self.store.phrase().map(|p| serde_json::json!({"phrase": p.trim()}))),
            ("POST", "/_api/identity") => done((|| {
                let phrase = match str_of("phrase") {
                    Some(p) => {
                        crate::keys::site_secret(&p, 0)?;
                        p.split_whitespace().collect::<Vec<_>>().join(" ")
                    }
                    None => crate::keys::new_phrase()?,
                };
                self.store.save_phrase(&phrase)?;
                self.sites_changed()?;
                Ok(serde_json::json!({"phrase": phrase}))
            })()),
            // Sign out: the sites go offline at once (their records say "off"; the same words can turn them on again anywhere),
            // then this computer forgets the words and the sites. Only with {"confirm": "sign out"}.
            ("POST", "/_api/identity/forget") => done((|| {
                if str_of("confirm").as_deref() != Some("sign out") {
                    bail!("Signing out needs the confirmation.");
                }
                let records = self.records.clone();
                let keys = self.hosting.all_keys();
                tokio::spawn(async move {
                    for (_, secret, _) in keys {
                        let _ = records.publish(secret, crate::records::Record { v: 1, addrs: vec![], udp: None, off: true, gone: false }).await;
                    }
                });
                self.store.forget_identity()?;
                self.sites_changed()?;
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/sites") => done((|| {
                self.store.phrase()?;
                let (name, dir, backend) = site_fields(&str_of)?;
                let tags = crate::store::check_tags(serde_json::from_value(body["tags"].clone()).unwrap_or_default())?;
                let site = self.store.add_site(&name, dir.as_deref(), backend.as_deref(), tags)?;
                if body.get("listed").and_then(|v| v.as_bool()) == Some(false) {
                    self.store.set_listed(&name, false)?;
                }
                let secret = crate::keys::site_secret(&self.store.phrase()?, site.index)?;
                self.sites_changed()?;
                Ok(serde_json::json!({"id": crate::keys::encode_id(&crate::keys::public_key(&secret))}))
            })()),
            ("POST", "/_api/sites/edit") => done((|| {
                let old = str_of("old").unwrap_or_default();
                let (name, dir, backend) = site_fields(&str_of)?;
                let tags = crate::store::check_tags(serde_json::from_value(body["tags"].clone()).unwrap_or_default())?;
                self.store.edit_site(&old, &name, dir.as_deref(), backend.as_deref(), tags)?;
                if let Some(listed) = body.get("listed").and_then(|v| v.as_bool()) {
                    self.store.set_listed(&name, listed)?;
                }
                self.sites_changed()?;
                Ok(serde_json::json!({"done": true}))
            })()),
            // Settings: Add a node. Saved for the next start (the window then restarts the node).
            ("POST", "/_api/nodes") => done((|| {
                let mut all = self.store.my_nodes();
                if let Some(remove) = str_of("remove") {
                    all.retain(|n| *n != remove);
                } else {
                    let node = crate::store::check_node(&str_of("node").unwrap_or_default())?;
                    if all.contains(&node) {
                        bail!("That node is already added.");
                    }
                    if all.len() >= 20 {
                        bail!("At most 20 nodes can be added by hand.");
                    }
                    all.push(node);
                }
                self.store.set_my_nodes(&all)?;
                self.status.bump();
                Ok(serde_json::json!({"nodes": all}))
            })()),
            ("GET", "/_api/backup") => done((|| {
                let phrase = self.store.phrase()?;
                let ids = self.store.sites()?.iter()
                    .map(|s| crate::keys::site_secret(&phrase, s.index).map(|k| crate::keys::encode_id(&crate::keys::public_key(&k))))
                    .collect::<Result<Vec<_>>>()?;
                self.store.backup(ids)
            })()),
            ("POST", "/_api/backup/restore") => done((|| {
                let phrase = self.store.phrase()?;
                let id_of = |i: u32| crate::keys::site_secret(&phrase, i).ok().map(|k| crate::keys::encode_id(&crate::keys::public_key(&k)));
                let (sites, aliases) = self.store.restore(&body["backup"], id_of)?;
                if let Some(m) = body["backup"]["settings"]["publish_minutes"].as_u64() {
                    let mut s = self.settings.lock().unwrap();
                    if [1, 5, 10, 30, 60].contains(&m) {
                        s.publish_minutes = m as u32;
                    }
                    s.vpn = body["backup"]["settings"]["vpn"].as_bool().unwrap_or(s.vpn);
                    self.store.save_settings(&s)?;
                apply_modes(&s);
                }
                self.sites_changed()?;
                Ok(serde_json::json!({"sites": sites, "aliases": aliases}))
            })()),
            ("POST", "/_api/sites/power") => done((|| {
                let on = body.get("on").and_then(|v| v.as_bool()).unwrap_or(true);
                let site = self.store.set_off(&str_of("name").unwrap_or_default(), !on)?;
                let key = crate::keys::public_key(&crate::keys::site_secret(&self.store.phrase()?, site.index)?);
                self.records.forget(&key);
                self.dialer.forget(&key);
                self.sites_changed()?;
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/sites/remove") => done((|| {
                let site = self.store.remove_site(&str_of("name").unwrap_or_default())?;
                let secret = crate::keys::site_secret(&self.store.phrase()?, site.index)?;
                let key = crate::keys::public_key(&secret);
                self.records.forget(&key);
                self.dialer.forget(&key);
                self.explore.forget_images(&crate::keys::encode_id(&key));
                self.sites_changed()?;
                // The network is told the site is gone for good, so Explore everywhere drops it.
                let records = self.records.clone();
                tokio::spawn(async move {
                    let _ = records.publish(secret, crate::records::Record { v: 1, addrs: vec![], udp: None, off: true, gone: true }).await;
                });
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/aliases") => done((|| {
                let (alias, key) = alias_fields(&str_of)?;
                if self.store.aliases()?.contains_key(&alias) {
                    bail!("The alias {alias} already exists. Edit it to point it to another key.");
                }
                self.store.set_alias(&alias, &key)?;
                self.status.bump();
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/aliases/edit") => done((|| {
                let (alias, key) = alias_fields(&str_of)?;
                self.store.edit_alias(&str_of("old").unwrap_or_default(), &alias, &key)?;
                self.status.bump();
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/subnames") => done((|| {
                let site = str_of("site").unwrap_or_default();
                let sub = str_of("sub").unwrap_or_default().to_ascii_lowercase();
                if sub.is_empty() || sub.len() > 40 || sub.len() == 52 || sub.starts_with('-')
                    || !sub.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
                    bail!("A subname uses a to z, 0 to 9 and -, up to 40 characters (blog, shop, docs).");
                }
                let target = str_of("target").unwrap_or_default();
                // One of this computer's sites by its name, or any site's key.
                let phrase = self.store.phrase()?;
                let own = self.store.sites()?.into_iter().find(|s| s.name.eq_ignore_ascii_case(&target));
                let key = match own {
                    Some(s) => crate::keys::encode_id(&crate::keys::public_key(&crate::keys::site_secret(&phrase, s.index)?)),
                    None => crate::keys::key_from(&target).map(|k| crate::keys::encode_id(&k))
                        .ok_or_else(|| anyhow::anyhow!("Point it to one of your sites (by its name) or to a site key."))?,
                };
                // Editing: the CNAME it was (moved or renamed CNAMEs leave their old name).
                let was = (str_of("was_site").unwrap_or_default(), str_of("was_sub").unwrap_or_default());
                let same = was.0 == site && was.1 == sub;
                if !same && self.store.sites()?.iter().any(|s| s.name == site && s.subs.contains_key(&sub)) {
                    bail!("{sub}.{site} already exists; edit that one instead.");
                }
                self.store.set_sub(&site, &sub, Some(&key))?;
                if !was.1.is_empty() && !same {
                    let _ = self.store.set_sub(&was.0, &was.1, None);
                }
                self.republish.notify_one();
                self.status.bump();
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/subnames/remove") => done((|| {
                self.store.set_sub(&str_of("site").unwrap_or_default(), &str_of("sub").unwrap_or_default(), None)?;
                self.republish.notify_one();
                self.status.bump();
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/aliases/remove") => done(self.store.remove_alias(&str_of("alias").unwrap_or_default()).map(|_| {
                self.status.bump();
                serde_json::json!({"done": true})
            })),
            ("GET", "/_api/explore") => json(StatusCode::OK, serde_json::json!({
                "live": self.explore.live.load(std::sync::atomic::Ordering::Relaxed),
                "checked_at": self.explore.checked_at.load(std::sync::atomic::Ordering::Relaxed),
                "sites": self.explore.list(),
            })),
            // Search the whole network (the index spread over the nodes); results join Explore's list.
            ("POST", "/_api/search") => {
                let q = crate::explore::words_of(&[body.get("q").and_then(|v| v.as_str()).unwrap_or("")]);
                let n = self.search_network(q).await;
                json(StatusCode::OK, serde_json::json!({"found": n}))
            }
            ("POST", "/_api/explore/refresh") => {
                self.explore_round().await;
                json(StatusCode::OK, serde_json::json!({"done": true}))
            }
            ("POST", "/_api/explore/live") => {
                let on = body.get("on").and_then(|v| v.as_bool()).unwrap_or(true);
                self.explore.live.store(on, std::sync::atomic::Ordering::Relaxed);
                if on {
                    self.explore.wake.notify_one();
                }
                json(StatusCode::OK, serde_json::json!({"done": true}))
            }
            // The window waits here until anything changes (or 25 s pass), then asks again: changes show at once.
            ("GET", "/_api/wait") => {
                let since: u64 = req_query.split('&').find_map(|p| p.strip_prefix("v=")).and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut rx = self.status.watch();
                if *rx.borrow() == since {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(25), rx.changed()).await;
                }
                json(StatusCode::OK, serde_json::json!({"v": self.status.version()}))
            }
            ("GET", "/_api/settings") => json(StatusCode::OK, serde_json::to_value(&*self.settings.lock().unwrap()).unwrap()),
            ("POST", "/_api/settings") => done((|| {
                let mut s = self.settings.lock().unwrap();
                if let Some(minutes) = body.get("publish_minutes").and_then(|v| v.as_u64()) {
                    if ![1, 5, 10, 30, 60].contains(&minutes) {
                        bail!("Choose publishing every 1, 5, 10, 30 or 60 minutes.");
                    }
                    s.publish_minutes = minutes as u32;
                }
                if let Some(on) = body.get("vpn").and_then(|v| v.as_bool()) {
                    s.vpn = on;
                }
                if let Some(on) = body.get("relay_visits").and_then(|v| v.as_bool()) {
                    s.relay_visits = on;
                }
                if let Some(on) = body.get("relay_for_others").and_then(|v| v.as_bool()) {
                    s.relay_for_others = on;
                }
                if let Some(on) = body.get("tor_visits").and_then(|v| v.as_bool()) {
                    s.tor_visits = on;
                }
                self.store.save_settings(&s)?;
                apply_modes(&s);
                self.publish_now.notify_one();
                self.status.bump();
                Ok(serde_json::json!({"done": true}))
            })()),
            ("POST", "/_api/publish") => {
                self.publish_now.notify_one();
                json(StatusCode::OK, serde_json::json!({"done": true}))
            }
            ("POST", "/_api/stop") => {
                tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    let _ = std::process::Command::new("kill").arg(std::process::id().to_string()).status();
                });
                json(StatusCode::OK, serde_json::json!({"done": true}))
            }
            _ => json(StatusCode::NOT_FOUND, serde_json::json!({"error": "Not found."})),
        }
    }

    /// After any change to the sites: serve the new list, publish at once, update Explore and the window.
    fn sites_changed(&self) -> Result<()> {
        self.hosting.load(&self.store)?;
        self.republish.notify_one();
        // A site kept out of Explore and search leaves this node's index at once (other holders drop it within 3 hours).
        let sites = self.store.sites().unwrap_or_default();
        for (name, secret, _) in self.hosting.all_keys() {
            if sites.iter().any(|x| x.name == name && x.unlisted) {
                self.explore.remove_posting(&crate::keys::encode_id(&crate::keys::public_key(&secret)));
            }
        }
        self.explore.set_own(&self.own_ids(), true);
        self.status.bump();
        self.explore.wake.notify_one();
        Ok(())
    }

    /// This computer's sites: (id, turned off, tags).
    fn own_ids(&self) -> Vec<(String, bool, Vec<crate::store::Tag>)> {
        let sites = self.store.sites().unwrap_or_default();
        // Sites their owner keeps out of Explore and search are not here at all (never offered, never posted).
        self.hosting.all_keys().iter().filter(|(name, _, _)| !sites.iter().any(|x| &x.name == name && x.unlisted)).map(|(name, s, off)| {
            let tags = sites.iter().find(|x| &x.name == name).map(|x| x.tags.clone()).unwrap_or_default();
            (crate::keys::encode_id(&crate::keys::public_key(s)), *off, tags)
        }).collect()
    }

    /// One Explore round: ask the nodes that announced themselves what they know (telling them ours), check every key heard
    /// of in the DHT, and read the front page of sites not read for 10 minutes.
    pub async fn explore_round(&self) {
        let ex = self.explore.clone();
        let Ok(_one) = ex.round.try_lock() else {
            // A round is already under way: wait for it instead of starting another.
            let _ = ex.round.lock().await;
            return;
        };
        ex.set_own(&self.own_ids(), false);
        // Keep the index's top place known, so the first search needs no lookup.
        self.peers_at_all(vec![crate::records::place(0, &[0u8; 32])]).await;
        // 1. Other nodes.
        let mine = ex.exchange();
        // Private mode (Tor): no exchange with other nodes, which would show them this computer's address; the list keeps
        // what it has and is still checked in the DHT. (Relay mode keeps exchanging: that is how relays are found, and it
        // shows only that this computer runs Grove, as the DHT does anyway.)
        let tor = self.settings.lock().unwrap().tor_visits;
        let peers = if tor { vec![] } else { self.records.explore_peers().await };
        let me = self.records.public_ip();
        let mut asks = tokio::task::JoinSet::new();
        // At most 64, no more than 2 from one IPv4 /24, in an order nobody outside can predict (so flooding the DHT's list
        // with low addresses does not decide whom this node hears).
        let mut peers: Vec<std::net::SocketAddrV4> = peers.into_iter().filter(|p| !(p.port() == self.node_port && (Some(*p.ip()) == me || p.ip().is_loopback()))).collect();
        {
            use sha2::{Digest, Sha256};
            let salt = crate::status::now() / 60;
            peers.sort_by_key(|p| -> [u8; 32] { Sha256::digest(format!("{salt}{p}")).into() });
        }
        let mut per24: std::collections::HashMap<[u8; 3], u32> = Default::default();
        let allow_local = crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed);
        peers.retain(|p| { let n = per24.entry(p.ip().octets()[..3].try_into().unwrap()).or_default(); *n += 1; *n <= 2 || allow_local });
        for p in peers.into_iter().take(64) {
            let mine = crate::explore::Exchange { sites: mine.sites.clone(), known: mine.known.clone(), dht: mine.dht, net: mine.net.clone() };
            if !crate::reach::is_global((*p.ip()).into()) {
                continue;
            }
            asks.spawn(async move { (p, crate::explore::ask(std::net::SocketAddr::V4(p), &mine).await) });
        }
        let mut answered = Vec::new();
        while let Some(r) = asks.join_next().await {
            if let Ok((p, Some(x))) = r {
                answered.push(p);
                ex.heard_grove_node((*p.ip()).into(), x.dht);
                ex.heard_from(x.sites.into_iter().chain(x.known), Some((*p.ip()).into()));
            }
        }
        ex.set_relays(answered);
        // 2. Others' records, straight from the DHT, at most 200 lookups a round: keys not yet checked first (at most 100),
        // then those checked longest ago. A small network is checked whole every round; a large one in turns.
        let ids = ex.due_checks(100, 200);
        let limit = Arc::new(tokio::sync::Semaphore::new(16));
        let mut checks = tokio::task::JoinSet::new();
        for id in ids {
            let (records, limit) = (self.records.clone(), limit.clone());
            checks.spawn(async move {
                let _p = limit.acquire().await;
                let key = crate::keys::decode_id(&id)?;
                Some((id, records.resolve_fresh(key).await))
            });
        }
        let now = crate::status::now();
        let mut gone = Vec::new();
        while let Some(r) = checks.join_next().await {
            let Ok(Some((id, record))) = r else { continue };
            ex.change(|e| {
                let Some(x) = e.get_mut(&id) else { return };
                match record {
                    Some(r) if r.gone => {
                        e.remove(&id);
                        gone.push(id.clone());
                    }
                    Some(r) => {
                        x.found = true;
                        x.active = !r.off && !r.addrs.is_empty();
                        x.misses = 0;
                        x.checked_at = now;
                    }
                    None => {
                        x.misses += 1;
                        // Never seen, or not seen three times in a row (records fade about two hours after their owner's
                        // computer stops): dropped.
                        if !x.found || x.misses >= 3 {
                            e.remove(&id);
                            gone.push(id.clone());
                        }
                    }
                }
            });
        }
        for id in gone {
            ex.forget_images(&id);
        }
        // 3. Front pages (title, description, picture, icon) of sites that are on: every 2 minutes with Realtime, else 10.
        let every = if ex.live.load(std::sync::atomic::Ordering::Relaxed) { 120 } else { 600 };
        let due: Vec<crate::explore::Entry> = ex.list().into_iter()
            .filter(|e| e.active && now.saturating_sub(e.meta_at) >= every).take(24).collect();
        let mut reads = tokio::task::JoinSet::new();
        // Others' tags, from their own signed item.
        let mut tag_reads = tokio::task::JoinSet::new();
        for e in due.iter().filter(|e| !e.own) {
            let (records, id) = (self.records.clone(), e.id.clone());
            tag_reads.spawn(async move {
                let tags = match crate::keys::decode_id(&id) { Some(k) => records.tags(k).await, None => None };
                (id, tags)
            });
        }
        for e in due {
            let mut me = self.meta_reader();
            me.no_punch = true;
            reads.spawn(async move {
                let found = tokio::time::timeout(std::time::Duration::from_secs(20), me.read(&e.id, e.own)).await.ok().flatten();
                (e.id, found)
            });
        }
        while let Some(r) = reads.join_next().await {
            let Ok((id, found)) = r else { continue };
            let Some((meta, icon, og)) = found else {
                // Not answering now: try again next round, but keep what was read before.
                continue;
            };
            let icon = ex.keep_image(&id, "icon", icon.as_deref());
            let og = ex.keep_image(&id, "og", og.as_deref());
            ex.change(|e| {
                if let Some(x) = e.get_mut(&id) {
                    x.keywords = meta.keywords;
                    x.title_cut = meta.title_cut;
                    x.desc_cut = meta.desc_cut;
                    x.title = meta.title;
                    x.desc = meta.desc;
                    x.icon = icon;
                    x.og = og;
                    x.meta_at = crate::status::now();
                }
            });
        }
        while let Some(r) = tag_reads.join_next().await {
            if let Ok((id, Some(tags))) = r {
                ex.set_tags(&id, tags);
            }
        }
        // How many Grove nodes this one knows (the index's top place).
        let top = self.peers_at_all(vec![crate::records::place(0, &[0u8; 32])]).await;
        let me = self.records.public_ip();
        let others = top.values().next().map(|v| v.iter().filter(|p| !(p.port() == self.node_port && (Some(*p.ip()) == me || p.ip().is_loopback()))).count()).unwrap_or(0);
        self.peers.store(others as u64, std::sync::atomic::Ordering::Relaxed);
        // 4. This computer's sites go into the search index.
        self.post_own().await;
        ex.finished();
    }

    /// The nodes at each of these places of the index, all looked up at once (kept 10 minutes; an empty place 2 minutes).
    async fn peers_at_all(&self, places: Vec<mainline::Id>) -> std::collections::HashMap<String, Vec<std::net::SocketAddrV4>> {
        let now = crate::status::now();
        let mut out = std::collections::HashMap::new();
        let mut asks = tokio::task::JoinSet::new();
        for at in places {
            let k = format!("{at:?}");
            if out.contains_key(&k) {
                continue;
            }
            if let Some((t, v)) = self.peer_cache.lock().unwrap().get(&k) {
                if now.saturating_sub(*t) < if v.is_empty() { 120 } else { 600 } {
                    out.insert(k, v.clone());
                    continue;
                }
            }
            out.insert(k.clone(), vec![]);
            let records = self.records.clone();
            asks.spawn(async move { (k, records.index_peers(at).await) });
        }
        while let Some(Ok((k, v))) = asks.join_next().await {
            self.peer_cache.lock().unwrap().insert(k.clone(), (crate::status::now(), v.clone()));
            out.insert(k, v);
        }
        out
    }

    /// The nodes at these places for a search: known ones at once (even if old; refreshed in the background), unknown ones
    /// looked up for at most a second.
    async fn peers_soon(&self, places: Vec<mainline::Id>) -> std::collections::HashMap<String, Vec<std::net::SocketAddrV4>> {
        let now = crate::status::now();
        let mut out = std::collections::HashMap::new();
        let mut missing = Vec::new();
        let mut stale = Vec::new();
        {
            let cache = self.peer_cache.lock().unwrap();
            for at in &places {
                let k = format!("{at:?}");
                match cache.get(&k) {
                    Some((t, v)) => {
                        if now.saturating_sub(*t) >= if v.is_empty() { 120 } else { 600 } {
                            stale.push(*at);
                        }
                        out.insert(k, v.clone());
                    }
                    None => missing.push(*at),
                }
            }
        }
        if !stale.is_empty() {
            let (records, cache) = (self.records.clone(), self.peer_cache.clone());
            tokio::spawn(async move {
                for at in stale {
                    let v = records.index_peers(at).await;
                    cache.lock().unwrap().insert(format!("{at:?}"), (crate::status::now(), v));
                }
            });
        }
        if !missing.is_empty() {
            if let Ok(more) = tokio::time::timeout(std::time::Duration::from_secs(1), self.peers_at_all(missing)).await {
                out.extend(more);
            }
        }
        out
    }

    /// This node's own addresses (as others would reach it), IPv4.
    fn own_addrs(&self) -> Vec<std::net::SocketAddrV4> {
        let mut me: Vec<std::net::SocketAddrV4> = self.status.snapshot().addrs.iter()
            .filter_map(|a| a.parse::<std::net::SocketAddr>().ok())
            .filter_map(|a| match a { std::net::SocketAddr::V4(v4) => Some(v4), _ => None }).collect();
        if let Some(ip) = self.records.public_ip() {
            me.push(std::net::SocketAddrV4::new(ip, self.node_port));
        }
        me
    }

    /// Where a word's postings go: the holders at level 0 always (where every searcher looks), and at the deepest level whose
    /// place has nodes from at least 4 networks.
    fn holders(word: &str, found: &std::collections::HashMap<String, Vec<std::net::SocketAddrV4>>) -> Vec<std::net::SocketAddrV4> {
        let h = crate::explore::word_hash(word);
        let at = |l: u8| found.get(&format!("{:?}", crate::records::place(l, &h))).cloned().unwrap_or_default();
        let mut out = crate::explore::pick_holders(word, &at(0));
        for l in [16u8, 8] {
            let deeper = crate::explore::pick_holders(word, &at(l));
            if deeper.len() >= 4 {
                for p in deeper {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
                break;
            }
        }
        out
    }

    /// Posts each of this computer's sites that is on (signed by its key) to the nodes holding its words; again when it changes
    /// and every 30 minutes (postings last 3 hours).
    async fn post_own(&self) {
        let ex = self.explore.clone();
        let now = crate::status::now();
        let keys = self.hosting.all_keys();
        let mut due = Vec::new();
        for e in ex.list().into_iter().filter(|e| e.own && e.active && e.meta_at > 0) {
            let Some(secret) = keys.iter().find(|k| crate::keys::encode_id(&crate::keys::public_key(&k.1)) == e.id).map(|k| k.1) else { continue };
            let tag_names: Vec<String> = e.tags.iter().map(|t| t.name.clone()).collect();
            let words = crate::explore::words_of(&[&e.title, &tag_names.join(" "), &e.keywords, &e.desc]);
            let what = format!("{}|{}|{:?}|{:?}", e.title, e.desc, e.tags, words);
            let before = ex.posted.lock().unwrap().get(&e.id).cloned();
            if let Some((w, _, at)) = &before {
                if *w == what && now.saturating_sub(*at) < 1800 {
                    continue;
                }
            }
            let mut posting = crate::explore::Posting { site: e.id.clone(), title: e.title.clone(), desc: e.desc.clone(), tags: e.tags.clone(),
                words, at: now, nonce: 0, nonce2: 0, sig: String::new() };
            // The work is done once per change of content and once an hour (about a second), then reused.
            (posting.nonce, posting.nonce2) = match &before {
                Some((w, nonce, at)) if *w == what && *at / 3600 == now / 3600 => *nonce,
                _ => {
                    let p = posting.clone();
                    let bits = crate::explore::WORK_BITS.load(std::sync::atomic::Ordering::Relaxed);
                    let bits2 = crate::explore::MEMORY_BITS.load(std::sync::atomic::Ordering::Relaxed);
                    tokio::task::spawn_blocking(move || (p.solve(bits), p.solve_memory(bits2))).await.unwrap_or((0, 0))
                }
            };
            let posting = posting.sign(&secret);
            // This node holds its own sites' postings too.
            ex.keep_posting(posting.clone(), std::net::IpAddr::from([127, 0, 0, 1]));
            due.push((e.id.clone(), what, posting));
        }
        if due.is_empty() {
            return;
        }
        let places: Vec<mainline::Id> = due.iter().flat_map(|d| d.2.words.iter().take(24))
            .flat_map(|w| { let h = crate::explore::word_hash(w); crate::records::LEVELS.map(|l| crate::records::place(l, &h)) }).collect();
        let found = self.peers_at_all(places).await;
        let mut sends = tokio::task::JoinSet::new();
        for (_, _, posting) in &due {
            let mut to: Vec<std::net::SocketAddrV4> = Vec::new();
            for w in posting.words.iter().take(24) {
                for p in Self::holders(w, &found) {
                    if !to.contains(&p) && to.len() < 40 {
                        to.push(p);
                    }
                }
            }
            let body = serde_json::to_vec(posting).unwrap_or_default();
            let me = self.own_addrs();
            for p in to.into_iter().filter(|p| !me.contains(p)) {
                let body = body.clone();
                if crate::reach::is_global((*p.ip()).into()) {
                    let site = posting.site.clone();
                    sends.spawn(async move {
                        let r = crate::explore::post_to(std::net::SocketAddr::V4(p), "/_grove/index", body).await;
                        let kept = r.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).is_some_and(|v| v["kept"] == true);
                        (site, kept)
                    });
                }
            }
        }
        // Recorded as posted only once a holder kept it (else it is tried again next round); a node with no other holder
        // yet keeps its own.
        let mut kept: std::collections::HashSet<String> = Default::default();
        let mut any = false;
        while let Some(r) = sends.join_next().await {
            any = true;
            if let Ok((site, true)) = r {
                kept.insert(site);
            }
        }
        for (id, what, p) in due {
            if kept.contains(&id) || !any {
                ex.posted.lock().unwrap().insert(id, (what, (p.nonce, p.nonce2), now));
            }
        }
    }

    /// Searches the network: asks the nodes at every level's place for each word (at most 4 words), keeps the results whose
    /// signature is right, then checks each in the DHT (on, off, or gone). Results join Explore's list; their number.
    pub async fn search_network(&self, q: Vec<String>) -> usize {
        // Private visits: the words would go to the index's nodes from this computer's address, so only what this node
        // already knows is searched.
        let private = { let s = self.settings.lock().unwrap(); s.tor_visits || s.relay_visits };
        if q.is_empty() || private {
            return 0;
        }
        // Level 0 is one place for every word; while it has under 100 nodes the network is small and every word lives there,
        // so the deeper levels are not asked (each new place asked costs a DHT lookup).
        // A search never waits long on the DHT: what is known already is used at once (looked up again meanwhile, for next
        // time), and a place not known yet gets at most a second.
        let top = crate::records::place(0, &[0u8; 32]);
        let small = self.peers_soon(vec![top]).await.values().next().map(|v| v.len() < 100).unwrap_or(true);
        let levels: &[u8] = if small { &[0] } else { &crate::records::LEVELS };
        let places: Vec<mainline::Id> = q.iter().take(4)
            .flat_map(|w| { let h = crate::explore::word_hash(w); levels.iter().map(move |l| crate::records::place(*l, &h)) }).collect();
        let found = self.peers_soon(places).await;
        // This node itself is searched directly (below), never through its own public address (most routers do not send a
        // computer's own connections back to it, which only waits out a timeout).
        let me = self.own_addrs();
        let mut peers: Vec<std::net::SocketAddrV4> = Vec::new();
        for w in q.iter().take(4) {
            let h = crate::explore::word_hash(w);
            for l in levels {
                let at = found.get(&format!("{:?}", crate::records::place(*l, &h))).cloned().unwrap_or_default();
                for p in crate::explore::pick_holders(w, &at) {
                    if !peers.contains(&p) {
                        peers.push(p);
                    }
                }
            }
        }
        let body = serde_json::to_vec(&crate::explore::Query { q: q.clone() }).unwrap_or_default();
        let mut asks = tokio::task::JoinSet::new();
        for p in peers.into_iter().filter(|p| !me.contains(p)).take(24) {
            let body = body.clone();
            if crate::reach::is_global((*p.ip()).into()) {
                asks.spawn(async move { crate::explore::post_to(std::net::SocketAddr::V4(p), "/_grove/search", body).await });
            }
        }
        let mut found: Vec<crate::explore::Posting> = self.explore.search_here(&q);
        // Answers that come within 1.5 seconds count; a node slower than that is not waited for.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1500);
        // At most 50 from each node that answers, taken in turns (one node cannot fill the results).
        let mut answers: Vec<Vec<crate::explore::Posting>> = Vec::new();
        while let Ok(Some(r)) = tokio::time::timeout_at(deadline, asks.join_next()).await {
            let Ok(Some(b)) = r else { continue };
            let list: Vec<crate::explore::Posting> = serde_json::from_slice::<Vec<crate::explore::Posting>>(&b).unwrap_or_default()
                .into_iter().take(50).collect();
            answers.push(list);
        }
        for i in 0..50 {
            for a in &answers {
                if let Some(p) = a.get(i) {
                    if !found.iter().any(|f| f.site == p.site) && q.iter().all(|w| p.words.contains(w)) && p.valid() {
                        found.push(p.clone());
                    }
                }
            }
        }
        found.truncate(200);
        // Shown at once (a posting is signed and at most 3 hours old); each one's own record is checked right after, which
        // marks it off or drops it if gone.
        self.explore.add_results(&found);
        let (records, ex) = (self.records.clone(), self.explore.clone());
        let ids: Vec<String> = found.iter().map(|p| p.site.clone()).collect();
        tokio::spawn(async move {
            let limit = Arc::new(tokio::sync::Semaphore::new(16));
            let mut checks = tokio::task::JoinSet::new();
            for id in ids {
                let (records, limit) = (records.clone(), limit.clone());
                checks.spawn(async move {
                    let _l = limit.acquire().await;
                    let key = crate::keys::decode_id(&id)?;
                    let r = tokio::time::timeout(std::time::Duration::from_secs(10), records.resolve_fresh(key)).await.ok().flatten();
                    Some((id, r))
                });
            }
            while let Some(Ok(Some((id, r)))) = checks.join_next().await {
                match r {
                    Some(r) if !r.gone => ex.mark(&id, &r),
                    _ => ex.drop_result(&id),
                }
            }
        });
        let n = found.len();
        self.explore.wake.notify_one();
        n
    }

    fn meta_reader(&self) -> MetaReader {
        let s = self.settings.lock().unwrap().clone();
        MetaReader { records: self.records.clone(), dialer: self.dialer.clone(), node_port: self.node_port, force_punch: self.force_punch,
            vpn: s.vpn, relay: s.relay_visits, tor: s.tor_visits, relays: if s.relay_visits { self.explore.relays() } else { vec![] }, own: self.own_addrs(),
            hosting: self.hosting.clone(), no_punch: false }
    }

    fn api_status(&self) -> Result<serde_json::Value> {
        let phrase = self.store.phrase().ok();
        let mut sites = Vec::new();
        if let Some(phrase) = &phrase {
            for s in self.store.sites()? {
                let id = crate::keys::encode_id(&crate::keys::public_key(&crate::keys::site_secret(phrase, s.index)?));
                let (kind, target) = match (&s.dir, &s.backend) {
                    (None, None) => ("waiting", String::new()),
                    (Some(d), _) => ("folder", d.display().to_string()),
                    (_, Some(b)) => ("backend", b.clone()),
                };
                sites.push(serde_json::json!({"name": s.name, "id": id, "kind": kind, "target": target, "off": s.off, "tags": s.tags, "listed": !s.unlisted,
                    "subs": s.subs.iter().map(|(k, v)| serde_json::json!({"sub": k, "key": v})).collect::<Vec<_>>()}));
            }
        }
        let aliases: Vec<_> = self.store.aliases()?.into_iter().map(|(a, id)| serde_json::json!({"alias": a, "id": id})).collect();
        Ok(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "identity": phrase.is_some(),
            "sites": sites,
            "aliases": aliases,
            "node": self.status.snapshot(),
            "now": crate::status::now(),
            "port": self.node_port,
            "gateway": self.port,
            "dec": {"names": crate::dns::set_up() && crate::dns::RUNNING.load(std::sync::atomic::Ordering::Relaxed), "port80": self.port80.load(std::sync::atomic::Ordering::Relaxed),
                "port80_why": self.port80_why.lock().unwrap().clone(), "works": self.dec_check.lock().unwrap().0,
                "server": self.dec_check.lock().unwrap().1.clone()},
            "https": {"authority": self.ca.pem_path.display().to_string(), "trusted": crate::https::system_trusts(),
                "port443": self.https.lock().unwrap().0,
                "works": self.https.lock().unwrap().1 && crate::https::system_trusts_current(&self.ca),
                "why": if crate::https::system_trusts() && !crate::https::system_trusts_current(&self.ca) {
                    "Grove's authority was renewed. Press Set up HTTPS once more.".to_string()
                } else { self.https.lock().unwrap().2.clone() }},
            "publish_minutes": self.settings.lock().unwrap().publish_minutes,
            "vpn": self.settings.lock().unwrap().vpn,
            "relay_visits": self.settings.lock().unwrap().relay_visits,
            "relay_for_others": self.settings.lock().unwrap().relay_for_others,
            "relays": self.explore.relays().len(),
            "tor_visits": self.settings.lock().unwrap().tor_visits,
            "tor_running": self.tor_running.load(std::sync::atomic::Ordering::Relaxed),
            "peers": self.peers.load(std::sync::atomic::Ordering::Relaxed),
            "my_nodes": self.store.my_nodes(),
            "dht_addr": self.records.public_ip().map(|ip| format!("{ip}:{}", self.explore.dht_port.load(std::sync::atomic::Ordering::Relaxed))),
        }))
    }

    /// The site key a name stands for: a 52-letter key (with .d, .dec or no ending), or one of the owner's aliases (blog.d is
    /// not blog.dec). A name with no ending, from <name>.localhost, tries the alias with .d, then .dec.
    fn id_of(&self, label: &str) -> Result<[u8; 32]> {
        if let Some(k) = crate::keys::key_from(label) {
            return Ok(k);
        }
        let aliases = self.store.aliases()?;
        let id = if crate::keys::ending_of(label).is_some() {
            aliases.get(label)
        } else {
            aliases.get(&format!("{label}.d")).or_else(|| aliases.get(&format!("{label}.dec")))
        };
        let id = id.with_context(|| format!("{label} is neither a site key nor one of your aliases"))?;
        crate::keys::decode_id(id).context("the alias points to an invalid key")
    }

    /// The same, and also a subname: blog.<site>.d is the site that <site> lists as "blog" in its signed subname list.
    async fn key_of(&self, label: &str) -> Result<[u8; 32]> {
        let direct = self.id_of(label);
        if direct.is_ok() {
            return direct;
        }
        let Some((sub, parent)) = label.split_once('.') else { return direct };
        let Ok(parent_key) = self.id_of(parent) else { return direct };
        // One of this computer's own sites: its list here is the newest; anyone else's comes from the network.
        let phrase = self.store.phrase().unwrap_or_default();
        let own = self.store.sites().unwrap_or_default().into_iter().find(|s| {
            crate::keys::site_secret(&phrase, s.index).map(|k| crate::keys::public_key(&k) == parent_key).unwrap_or(false)
        });
        let names = match own {
            Some(s) => crate::records::Names { v: 1, names: s.subs },
            None => self.records.names(parent_key).await,
        };
        match names.names.get(sub) {
            Some(k) => crate::keys::decode_id(k).context("the subname points to an invalid key"),
            None => bail!("{parent} has no subname {sub}"),
        }
    }

    async fn fetch(&self, label: &str, req: Request<hyper::body::Incoming>, proto: &str) -> Result<Response<Body>> {
        // No service workers on Grove sites: one installed during a normal visit would keep answering, and fetching the web
        // straight from this computer, after private mode is turned on.
        if req.headers().get("service-worker").is_some() {
            return Ok(text(StatusCode::NOT_FOUND, "Grove sites cannot install service workers."));
        }
        let key = self.key_of(label).await?;
        let id = crate::keys::encode_id(&key);
        let (io, ekm) = self.meta_reader().open(key, &id).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(conn);
        let (mut parts, body) = req.into_parts();
        let path = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
        parts.uri = path.parse()?;
        // The name and scheme the visitor used go along, so the owner's server can build its links and redirects for them.
        let name = if crate::keys::ending_of(label).is_some() { label.to_string() } else { format!("{id}.d") };
        // Origin and Referer name the address the browser used (maybe <name>.localhost:7777); the owner's computer is told the
        // site's own name instead, so it can match them to its server.
        let used = parts.headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let (from, to) = (format!("{proto}://{used}"), format!("{proto}://{name}"));
        for k in ["origin", "referer"] {
            if let Some(v) = parts.headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_string) {
                // Exactly this address (not one that only starts like it); from anywhere else (another Grove site, the
                // web) it is not passed on, so a site never learns where its visitor came from.
                if !used.is_empty() && (v == from || v.starts_with(&format!("{from}/"))) {
                    parts.headers.insert(k, format!("{to}{}", &v[from.len()..]).parse()?);
                } else if k == "origin" {
                    // Said, not hidden: a site's own check against requests from elsewhere still sees one came.
                    parts.headers.insert(k, "null".parse()?);
                } else {
                    parts.headers.remove(k);
                }
            }
        }
        parts.headers.insert("x-forwarded-host", name.parse()?);
        parts.headers.insert("x-forwarded-proto", proto.parse()?);
        parts.headers.insert("host", format!("{id}.dec").parse()?);
        let res = sender.send_request(Request::from_parts(parts, body)).await?;
        let (mut parts, body) = res.into_parts();
        // Only the site's own computer can sign this connection's secret with the site's key.
        let ok = parts.headers.get("x-grove-proof").and_then(|v| v.to_str().ok()).is_some_and(|p| crate::serve::check_proof(&key, &ekm, &id, p));
        if !ok {
            // Not kept: the next visit connects afresh (to another of its addresses).
            self.dialer.forget(&key);
            self.records.forget(&key);
            bail!("the computer that answered could not prove it holds the site's key");
        }
        // A site cannot make the browser ask for a password as if it came from Grove itself.
        if parts.status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            parts.status = StatusCode::BAD_GATEWAY;
        }
        parts.headers.remove("proxy-authenticate");
        parts.headers.remove("proxy-connection");
        parts.headers.remove("x-grove-proof");
        // Private visits (Tor or a relay): the page may load nothing from the ordinary web, which the browser would fetch
        // straight from this computer (a picture or script from the owner's own server would show the visitor's address).
        let private = { let s = self.settings.lock().unwrap(); s.tor_visits || s.relay_visits };
        // Pages are never kept by the browser: a copy cached during a normal visit would come back without the private
        // mode's limits.
        let page = parts.headers.get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|t| t.to_ascii_lowercase().starts_with("text/html"));
        if page {
            parts.headers.insert("cache-control", "no-store".parse()?);
        }
        if private {
            // Nothing that makes the browser contact the ordinary web by itself: reports, error logging, early hints, timed
            // redirects (the site's own reporting addresses are taken out of its policy too).
            for k in ["content-security-policy-report-only", "report-to", "reporting-endpoints", "nel", "link", "refresh"] {
                parts.headers.remove(k);
            }
            let own: Vec<String> = parts.headers.get_all("content-security-policy").iter().filter_map(|v| v.to_str().ok())
                .map(|p| p.split(';').filter(|d| { let d = d.trim().to_ascii_lowercase(); !d.starts_with("report-uri") && !d.starts_with("report-to") })
                    .collect::<Vec<_>>().join(";")).collect();
            parts.headers.remove("content-security-policy");
            for p in own.into_iter().filter(|p| !p.trim().is_empty()) {
                if let Ok(v) = p.parse() {
                    parts.headers.append("content-security-policy", v);
                }
            }
            parts.headers.append("content-security-policy",
                "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; style-src 'self' 'unsafe-inline' data:; form-action 'self'; frame-ancestors 'self'".parse()?);
        }
        parts.headers.insert("referrer-policy", "no-referrer".parse()?);
        parts.headers.insert("x-dns-prefetch-control", "off".parse()?);
        // A site's cookies stay its own (no Domain= reaching other names).
        let cookies: Vec<String> = parts.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok())
            .map(|c| c.split(';').filter(|p| !p.trim().to_ascii_lowercase().starts_with("domain=")).collect::<Vec<_>>().join(";")).collect();
        parts.headers.remove("set-cookie");
        for c in cookies {
            if let Ok(v) = c.parse() {
                parts.headers.append("set-cookie", v);
            }
        }
        Ok(Response::from_parts(parts, boxed(body)))
    }

    fn start_page(&self) -> Response<Body> {
        let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
        let mut mine = String::new();
        let phrase = self.store.phrase().unwrap_or_default();
        let link = |name: &str| {
            let name = if crate::keys::ending_of(name).is_some() { name.to_string() } else { format!("{name}.d") };
            if self.dec_check.lock().unwrap().0 { format!("http://{name}/") } else { format!("http://{name}.localhost:{}/", self.port) }
        };
        for s in self.store.sites().unwrap_or_default() {
            if let Ok(secret) = crate::keys::site_secret(&phrase, s.index) {
                let id = crate::keys::encode_id(&crate::keys::public_key(&secret));
                mine.push_str(&format!(
                    "<li><b>{}</b> <a href=\"{}\">open</a><br><code>{id}</code></li>",
                    esc(&s.name), link(&id)));
            }
        }
        let mut aliases = String::new();
        for (a, id) in self.store.aliases().unwrap_or_default() {
            aliases.push_str(&format!(
                "<li><a href=\"{}\"><b>{}</b></a> → <code>{}</code></li>", link(&esc(&a)), esc(&a), esc(&id)));
        }
        let none = "<li class=m>None yet.</li>";
        let html = format!(r#"<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Grove</title><style>
:root{{color-scheme:light dark;--bg:#fafaf8;--text:#1b1c20;--muted:#6b6d75;--line:rgba(27,28,32,.1)}}
@media (prefers-color-scheme:dark){{:root{{--bg:#141518;--text:#ececee;--muted:#9a9ca4;--line:rgba(255,255,255,.1)}}}}
body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}}
main{{max-width:720px;margin:48px auto;padding:0 16px}} h1{{font-size:28px;margin:0 0 4px}} h2{{font-size:16px;margin:32px 0 8px}}
p,.m{{color:var(--muted)}} ul{{list-style:none;padding:0;margin:0}} li{{padding:12px 0;border-top:1px solid var(--line)}}
code{{font-size:12.5px;color:var(--muted);word-break:break-all}} a{{color:inherit}}
</style><main><h1>Grove</h1><p>Sites open straight from their owners' computers, found by their keys. Nobody in between.</p>
<h2>Your sites</h2><ul>{}</ul><h2>Your aliases</h2><ul>{}</ul></main>"#,
            if mine.is_empty() { none } else { &mine }, if aliases.is_empty() { none } else { &aliases });
        let mut r = text(StatusCode::OK, "");
        *r.body_mut() = boxed(http_body_util::Full::new(bytes::Bytes::from(html)));
        r.headers_mut().insert("content-type", "text/html; charset=utf-8".parse().unwrap());
        r
    }
}

/// Opens connections to sites (for visits and for Explore's reads of front pages).
/// A port a site may be on: 80, 443, or 1024 and up (a made-up record cannot aim visitors at mail, SSH or other services).
fn site_port(p: u16) -> bool {
    p == 80 || p == 443 || p >= 1024
}

/// Connections whose computer has proven the site's key (by their TLS exporter secret, unique to each connection), so a kept
/// QUIC connection is not asked again for every page.
fn proven(ekm: &[u8; 32]) -> bool {
    PROVEN.lock().unwrap().contains(ekm)
}
static PROVEN: std::sync::Mutex<std::collections::BTreeSet<[u8; 32]>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Asks the computer at the other end to prove it holds the site's key over this very connection (GET /_grove/proof: no
/// cookie, no path of the visitor's, nothing else), and hands the connection back only if it does.
async fn prove<I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut io: I, key: &[u8; 32], id: &str, ekm: &[u8; 32]) -> Result<I> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = async {
        io.write_all(format!("GET /_grove/proof HTTP/1.1\r\nHost: {id}.dec\r\nContent-Length: 0\r\n\r\n").as_bytes()).await?;
        io.flush().await?;
        // The answer's head, read one byte at a time so nothing after it is taken from the connection (an empty 204).
        let mut head = Vec::with_capacity(512);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= 8192 {
                bail!("the answer to the proof was too long");
            }
            head.push(io.read_u8().await?);
        }
        Ok::<_, anyhow::Error>(head)
    };
    let head = tokio::time::timeout(std::time::Duration::from_secs(15), ask).await
        .map_err(|_| anyhow::anyhow!("the site's computer did not prove its key in time"))??;
    let head = String::from_utf8_lossy(&head);
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let proof = lines.filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case("x-grove-proof")).map(|(_, v)| v.trim());
    if !status.starts_with("HTTP/1.1 204") || !proof.is_some_and(|p| crate::serve::check_proof(key, ekm, id, p)) {
        bail!("the computer that answered could not prove it holds the site's key");
    }
    let mut set = PROVEN.lock().unwrap();
    if set.len() >= 10_000 {
        set.clear();
    }
    set.insert(*ekm);
    Ok(io)
}

pub struct MetaReader {
    records: Arc<Records>,
    dialer: Arc<crate::quic::Dialer>,
    node_port: u16,
    force_punch: bool,
    /// VPN mode: a knock leaves no IPv6 address of this computer.
    vpn: bool,
    /// Private visits: through one of these relays only (never straight to the site).
    relay: bool,
    /// Private mode: through Tor only (never straight, never through a relay).
    tor: bool,
    relays: Vec<std::net::SocketAddrV4>,
    own: Vec<std::net::SocketAddrV4>,
    /// Explore's reads: direct connections only, never a knock or hole punch (a made-up record cannot turn every node's
    /// Explore into traffic toward an address of its choosing).
    no_punch: bool,
    /// This computer's own sites, opened right here (nothing to hide from yourself, and nothing goes out).
    hosting: Arc<crate::serve::Hosting>,
}

impl MetaReader {
    /// A connection to the site's computer: a QUIC connection already open; else TLS on TCP and QUIC tried at once; else a
    /// knock and a hole punch (up to 20 s).
    /// A connection to the site's computer, with that connection's own secret (the owner's proof is checked against it).
    /// A connection to the site's computer that has PROVEN it holds the site's key, before anything of the visitor's is sent
    /// on it: whoever answers (a relay, a Tor exit, anyone on the way, a computer that took over an old address) learns no
    /// cookie, form or even path unless it is the owner's computer.
    async fn open(&self, key: [u8; 32], id: &str) -> Result<(Box<dyn Io>, [u8; 32])> {
        let (io, ekm) = self.open_raw(key, id).await?;
        if proven(&ekm) {
            return Ok((io, ekm));
        }
        match prove(io, &key, id, &ekm).await {
            Ok(io) => Ok((io, ekm)),
            Err(e) => {
                self.dialer.forget(&key);
                self.records.forget(&key);
                Err(e)
            }
        }
    }

    async fn open_raw(&self, key: [u8; 32], id: &str) -> Result<(Box<dyn Io>, [u8; 32])> {
        // A site this computer serves: straight to it here, in every mode. Going out through Tor or a relay to come back in
        // hides nothing (it is your own computer) and fails when the router does not let visitors in.
        if self.hosting.secret(id).is_some() {
            return self.tcp(key, id, &[std::net::SocketAddr::from(([127, 0, 0, 1], self.node_port))]).await;
        }
        if self.tor {
            return self.through_tor(key, id).await;
        }
        if self.relay {
            return tokio::time::timeout(std::time::Duration::from_secs(45), self.through_relay(key, id)).await
                .map_err(|_| anyhow::anyhow!("no relay reached the site's computer within 45 s"))?;
        }
        if let Some(conn) = self.dialer.cached(&key) {
            // A kept connection with every stream in use: a new connection instead of waiting with no end.
            if let Ok(Ok((send, recv))) = tokio::time::timeout(std::time::Duration::from_secs(3), conn.open_bi()).await {
                return Ok((Box::new(tokio::io::join(recv, send)), quic_ekm(&conn)?));
            }
        }
        let record = self.records.resolve(key).await?;
        // Asked again on the next visit: the owner may turn it on any moment.
        if record.gone {
            self.records.forget(&key);
            bail!("its owner has removed this site");
        }
        if record.off {
            self.records.forget(&key);
            bail!("its owner has turned this site off for now");
        }
        // Only public addresses (a record could name this computer or the home network).
        let mut record = record;
        record.addrs.retain(|a| crate::reach::is_global(a.ip()) && site_port(a.port()));
        if record.udp.is_some_and(|p| !site_port(p)) {
            record.udp = None;
        }
        // VPN mode: IPv4 only (most VPNs do not carry IPv6, which would go out from home).
        if self.vpn {
            record.addrs.retain(|a| a.is_ipv4());
        }
        // At most 4 (a record naming many addresses cannot make visitors connect to many computers).
        record.addrs.truncate(4);
        let udp: Vec<std::net::SocketAddr> = match record.udp {
            Some(p) => record.addrs.iter().map(|a| std::net::SocketAddr::new(a.ip(), p)).collect(),
            None => vec![],
        };
        if !self.force_punch {
            let tcp = self.tcp(key, id, &record.addrs);
            // QUIC: a connection, then its proof, as one step, so TCP keeps being read meanwhile (a computer that answers QUIC
            // but cannot prove the key neither ends nor holds up the visit).
            let quic = async {
                match self.dialer.try_all(key, id, &udp, std::time::Duration::from_secs(3)).await {
                    Some(conn) => self.quic_proven(key, id, conn).await.ok(),
                    None => None,
                }
            };
            tokio::pin!(tcp, quic);
            let (mut tcp_done, mut quic_done) = (false, udp.is_empty());
            while !(tcp_done && quic_done) {
                tokio::select! {
                    r = &mut tcp, if !tcp_done => match r { Ok(io) => return Ok(io), Err(_) => tcp_done = true },
                    r = &mut quic, if !quic_done => match r { Some(io) => return Ok(io), None => quic_done = true },
                }
            }
        }
        // No answer: the owner may have just turned it off or removed it (its newest record says so).
        if let Some(r) = self.records.resolve_fresh(key).await {
            if r.gone || r.off {
                self.records.forget(&key);
                bail!(if r.gone { "its owner has removed this site" } else { "its owner has turned this site off for now" });
            }
        }
        if udp.is_empty() || self.no_punch {
            self.records.forget(&key);
            bail!("the site's computer did not answer; it may be off");
        }
        // Knock, then keep trying while the owner's node sends packets our way.
        let knock = crate::records::Knock { port: self.dialer.port, v6: if self.vpn { vec![] } else { crate::reach::global_v6() } };
        self.records.knock(key, knock).await?;
        let punched = async {
            for _ in 0..10 {
                if let Some(conn) = self.dialer.try_all(key, id, &udp, std::time::Duration::from_secs(2)).await {
                    if let Ok(io) = self.quic_proven(key, id, conn).await {
                        return Some(io);
                    }
                }
            }
            None
        };
        // At most 30 s in all.
        if let Ok(Some(io)) = tokio::time::timeout(std::time::Duration::from_secs(30), punched).await {
            return Ok(io);
        }
        self.records.forget(&key);
        bail!("the site's computer did not answer, even through a hole punch; it may be off")
    }

    /// TLS on TCP to every address at once; the first that proves the site's key wins.
    /// Private mode: TLS 1.3 to the site's computer through Tor (a circuit of its own per site). Never anything else: without
    /// Tor running, the visit fails.
    async fn through_tor(&self, key: [u8; 32], id: &str) -> Result<(Box<dyn Io>, [u8; 32])> {
        let Some(socks) = crate::tor::socks().await else {
            bail!("private mode needs Tor running on this computer (sudo apt install tor), or turn private mode off in Privacy");
        };
        let record = self.records.resolve(key).await?;
        if record.gone || record.off {
            self.records.forget(&key);
            bail!("its owner has turned this site off or removed it");
        }
        // Every address at once (each through its own Tor stream, same circuit), the first that proves the site wins; the whole
        // visit at most 45 s, so a site Tor cannot reach fails with a page instead of loading forever.
        let addrs: Vec<std::net::SocketAddr> = record.addrs.iter().copied().filter(|a| crate::reach::is_global(a.ip()) && site_port(a.port())).take(4).collect();
        if addrs.is_empty() {
            bail!("the site's computer has no address Tor can reach");
        }
        let mut tries = tokio::task::JoinSet::new();
        for a in addrs {
            let id = id.to_string();
            tries.spawn(async move {
                let tcp = crate::tor::connect(socks, a, &id).await.with_context(|| if a.is_ipv4() { "its IPv4 address" } else { "its IPv6 address" })?;
                let tls = tokio_rustls::TlsConnector::from(Arc::new(crate::explore::hidden_client()))
                    .connect(ServerName::IpAddress(a.ip().into()), tcp).await?;
                let mut ekm = [0u8; 32];
                tls.get_ref().1.export_keying_material(&mut ekm, &crate::serve::proof_label(), None)?;
                let tls = prove(tls, &key, &id, &ekm).await?;
                Ok::<_, anyhow::Error>((tls, ekm))
            });
        }
        let first = async {
            let mut last = anyhow::anyhow!("no address answered");
            while let Some(done) = tries.join_next().await {
                match done {
                    Ok(Ok((tls, ekm))) => return Ok((tls, ekm)),
                    Ok(Err(e)) => last = e,
                    Err(e) => last = e.into(),
                }
            }
            Err(last)
        };
        match tokio::time::timeout(std::time::Duration::from_secs(45), first).await {
            Ok(Ok((tls, ekm))) => Ok((Box::new(tls) as Box<dyn Io>, ekm)),
            Ok(Err(e)) => Err(anyhow::anyhow!("Tor could not reach the site's computer ({e:#}). Its owner's router may not let visitors in from the Internet.")),
            Err(_) => bail!("Tor could not reach the site's computer within 45 s (it may not let visitors in from the Internet; its owner's router must forward the site's port)"),
        }
    }

    /// A private visit: the site's record looked up here, then a tunnel through a relay (not the site's own computer, not
    /// this one); up to three relays tried. Never straight to the site: if no relay can reach it, the visit fails.
    async fn through_relay(&self, key: [u8; 32], id: &str) -> Result<(Box<dyn Io>, [u8; 32])> {
        let record = self.records.resolve(key).await?;
        if record.gone || record.off {
            self.records.forget(&key);
            bail!("its owner has turned this site off or removed it");
        }
        let owner: Vec<std::net::IpAddr> = record.addrs.iter().map(|a| a.ip()).filter(|ip| crate::reach::is_global(*ip)).collect();
        let Some(owner_ip) = owner.first().copied() else { bail!("the site's computer has no address a relay can reach") };
        let mut last = anyhow::anyhow!("no relay is known yet (Explore finds them within a few minutes)");
        for r in self.relays.iter().filter(|r| !owner.contains(&std::net::IpAddr::V4(*r.ip())) && !self.own.contains(r)).take(3) {
            // Proven here, inside the tunnel: a relay that tunnels somewhere else is passed over for the next one.
            match crate::relay::through(std::net::SocketAddr::V4(*r), id, owner_ip).await {
                Ok((tls, ekm)) => match prove(tls, &key, id, &ekm).await {
                    Ok(tls) => return Ok((Box::new(tls), ekm)),
                    Err(e) => last = e,
                },
                Err(e) => last = e,
            }
        }
        Err(last.context("could not reach the site through a relay"))
    }

    /// TLS 1.3 on TCP to every address at once, with no site name sent; the first that connects wins (its proof is checked
    /// on its answer).
    /// A new QUIC connection, kept for the next pages only once its computer has proven the site's key.
    async fn quic_proven(&self, key: [u8; 32], id: &str, conn: quinn::Connection) -> Result<(Box<dyn Io>, [u8; 32])> {
        let ekm = quic_ekm(&conn)?;
        let (s, r) = tokio::time::timeout(std::time::Duration::from_secs(5), conn.open_bi()).await
            .map_err(|_| anyhow::anyhow!("the connection took too long"))??;
        let io = prove(tokio::io::join(r, s), &key, id, &ekm).await?;
        self.dialer.remember(key, conn);
        Ok((Box::new(io), ekm))
    }

    /// TLS on TCP to every address at once; the first whose computer proves the site's key wins (a faster impostor at one
    /// address cannot stand in for the owner at another).
    async fn tcp(&self, key: [u8; 32], id: &str, addrs: &[std::net::SocketAddr]) -> Result<(Box<dyn Io>, [u8; 32])> {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(crate::explore::hidden_client()));
        let mut tries = tokio::task::JoinSet::new();
        for addr in addrs.to_vec() {
            let (connector, id) = (connector.clone(), id.to_string());
            tries.spawn(async move {
                let tcp = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::TcpStream::connect(addr)).await??;
                let tls = tokio::time::timeout(std::time::Duration::from_secs(10), connector.connect(ServerName::IpAddress(addr.ip().into()), tcp)).await??;
                let mut ekm = [0u8; 32];
                tls.get_ref().1.export_keying_material(&mut ekm, &crate::serve::proof_label(), None)?;
                let tls = prove(tls, &key, &id, &ekm).await?;
                Ok::<_, anyhow::Error>((tls, ekm))
            });
        }
        let mut last = None;
        while let Some(done) = tries.join_next().await {
            match done? {
                Ok((tls, ekm)) => return Ok((Box::new(tls), ekm)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no address")))
    }

    /// A site's front page: its title, description, and icon and picture (bytes), or None when it does not answer. This
    /// computer's own sites are read here directly.
    pub async fn read(&self, id: &str, own: bool) -> Option<(crate::explore::Meta, Option<Vec<u8>>, Option<Vec<u8>>)> {
        use http_body_util::BodyExt;
        let key = crate::keys::decode_id(id)?;
        // GET a path of the site (following its own redirects within the site): where it ended and the body (up to 1 MB).
        // Each GET on its own connection, since a site's server may close one after each answer.
        let get = async |path: &str| -> Option<(String, Vec<u8>)> {
            let mut path = path.to_string();
            for _ in 0..4 {
                let (io, ekm) = if own {
                    self.tcp(key, id, &[std::net::SocketAddr::from(([127, 0, 0, 1], self.node_port))]).await.ok()?
                } else {
                    self.open(key, id).await.ok()?
                };
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.ok()?;
                tokio::spawn(conn);
                let req = Request::get(path.as_str()).header("host", format!("{id}.dec")).header("x-forwarded-host", format!("{id}.d"))
                    .header("x-forwarded-proto", "http").header("user-agent", "Grove Explore")
                    .body(http_body_util::Empty::<bytes::Bytes>::new()).ok()?;
                let res = sender.send_request(req).await.ok()?;
                let proven = res.headers().get("x-grove-proof").and_then(|v| v.to_str().ok()).is_some_and(|p| crate::serve::check_proof(&key, &ekm, id, p));
                if !proven {
                    return None;
                }
                if res.status().is_redirection() {
                    let loc = res.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    drop(res); // a redirect's body is never read (it could be endless)
                    match crate::explore::source(&loc, id, &path) {
                        Some(crate::explore::Src::Path(p)) => { path = p; continue }
                        _ => return None,
                    }
                }
                if !res.status().is_success() {
                    return None;
                }
                let b = http_body_util::Limited::new(res.into_body(), 1_000_000).collect().await.ok()?.to_bytes();
                return Some((path, b.to_vec()));
            }
            None
        };
        let (page, html) = get("/").await?;
        let meta = crate::explore::parse(&String::from_utf8_lossy(&html));
        let picture = async |href: &str| -> Option<Vec<u8>> {
            let bytes = match crate::explore::source(href, id, &page)? {
                crate::explore::Src::Data(b) => b,
                crate::explore::Src::Path(p) => get(&p).await?.1,
                crate::explore::Src::Web(u) => {
                    // A picture on the site's own web address is usually on its server too: asked there first (privately, over
                    // the proven connection); else from the web, over https only.
                    let path = u.parse::<hyper::Uri>().ok().and_then(|x| x.path_and_query().map(|p| p.as_str().to_string()));
                    let here = match path {
                        Some(p) => get(&p).await.map(|x| x.1).filter(|b| crate::explore::image_kind(b).is_some()),
                        None => None,
                    };
                    match here {
                        Some(b) => b,
                        None => {
                            let secure = u.strip_prefix("http://").map(|r| format!("https://{r}")).unwrap_or(u);
                            tokio::time::timeout(std::time::Duration::from_secs(8), crate::explore::web_get(&secure)).await.ok()??
                        }
                    }
                }
            };
            crate::explore::image_kind(&bytes).map(|_| bytes)
        };
        let icon = match meta.icon.as_str() {
            "" => picture("/favicon.ico").await,
            h => match picture(h).await { Some(b) => Some(b), None => picture("/favicon.ico").await },
        };
        let og = if meta.og.is_empty() { None } else { picture(&meta.og.clone()).await };
        Some((meta, icon, og))
    }
}

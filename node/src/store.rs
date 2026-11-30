//! The node's folder (default ~/.grove): phrase.txt (the identity, readable by its owner only), sites.json (this computer's
//! sites) and aliases.json (readable nicknames for other people's keys, like bookmarks with a keyword).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A label the owner gives a site (like a video's tags), with its colour (#RRGGBB). Shown in Explore and searchable.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Tag {
    pub name: String,
    pub color: String,
}

/// The most tags a site can have.
pub const MAX_TAGS: usize = 21;

/// Tags as kept in the DHT: [name, colour without #] pairs, the shortest form (one DHT item holds 1000 bytes).
pub fn compact(tags: &[Tag]) -> Vec<[String; 2]> {
    tags.iter().map(|t| [t.name.clone(), t.color.trim_start_matches('#').to_string()]).collect()
}

/// Up to 21 tags of up to 24 characters each, colours as #RRGGBB; duplicates dropped.
pub fn check_tags(tags: Vec<Tag>) -> Result<Vec<Tag>> {
    // Far too many is refused before any work (each one is compared with the others).
    if tags.len() > MAX_TAGS * 4 {
        bail!("A site has at most {MAX_TAGS} tags.");
    }
    let mut out: Vec<Tag> = Vec::new();
    for t in tags {
        let name = t.name.split_whitespace().collect::<Vec<_>>().join(" ");
        if name.is_empty() {
            continue;
        }
        if name.chars().count() > 24 {
            bail!("A tag has at most 24 characters ({name}).");
        }
        let c = t.color.trim().to_ascii_uppercase();
        let color = if c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit()) { c } else { "#6B7280".into() };
        if !out.iter().any(|o| o.name.eq_ignore_ascii_case(&name)) {
            out.push(Tag { name, color });
        }
    }
    if out.len() > MAX_TAGS {
        bail!("A site has at most {MAX_TAGS} tags.");
    }
    if serde_json::to_vec(&compact(&out))?.len() > 950 {
        bail!("These tags are too long altogether. Use shorter names or fewer tags.");
    }
    Ok(out)
}

/// 32 random bytes from the system; the program stops rather than go on with predictable ones.
pub fn random32() -> [u8; 32] {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("the system's random source could not be read");
    b
}

/// Whether a port is free now: UDP, and TCP too for the site port (checked the way the node will open it, with address
/// reuse, so a port this node itself just closed counts as free).
pub fn port_free(port: u16, tcp_too: bool) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    let try_bind = |ty: Type, proto: Protocol| -> bool {
        let Ok(s) = Socket::new(Domain::IPV6, ty, Some(proto)) else { return false };
        let _ = s.set_only_v6(false);
        if ty == Type::STREAM {
            let _ = s.set_reuse_address(true);
        }
        s.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into()).is_ok()
    };
    let v6 = try_bind(Type::DGRAM, Protocol::UDP) && (!tcp_too || try_bind(Type::STREAM, Protocol::TCP));
    // A computer with IPv6 turned off: checked on IPv4.
    v6 || (Socket::new(Domain::IPV6, Type::DGRAM, None).is_err()
        && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok() && (!tcp_too || std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()))
}

/// A free port picked at random between 20000 and 59999 (not one of `not`); tries up to 500, then lets the system choose.
pub fn pick_port(tcp_too: bool, not: &[u16]) -> u16 {
    use std::io::Read;
    for _ in 0..500 {
        let mut r = [0u8; 2];
        if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut r)).is_err() {
            break;
        }
        let p = 20000 + (u16::from_le_bytes(r) % 40000);
        if !not.contains(&p) && port_free(p, tcp_too) {
            return p;
        }
    }
    std::net::UdpSocket::bind(("0.0.0.0", 0)).ok().and_then(|s| s.local_addr().ok()).map(|a| a.port()).unwrap_or(0)
}

/// A node's address as typed: `IP:port`, `[IPv6]:port` or `name:port` (letters, digits, dots and hyphens); the same written
/// one way.
pub fn check_node(text: &str) -> Result<String> {
    let t = text.trim();
    if let Ok(a) = t.parse::<std::net::SocketAddr>() {
        if a.port() == 0 {
            bail!("The port must be a number from 1 to 65535.");
        }
        return Ok(a.to_string());
    }
    let Some((host, port)) = t.rsplit_once(':') else { bail!("Write the address as IP:port, like 203.0.113.5:6881.") };
    let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or_else(|| anyhow::anyhow!("The port must be a number from 1 to 65535."))?;
    if host.is_empty() || host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        bail!("Write the address as IP:port, like 203.0.113.5:6881 (or name:port).");
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Site {
    pub name: String,
    pub index: u32,
    /// A folder served as files, or
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<PathBuf>,
    /// a local backend (e.g. http://127.0.0.1:8000, PHP's built-in server) that gets every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Turned off by its owner: not served, and its record says so (Explore shows it as inactive).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
    /// Not listed: never offered to other nodes in Explore or put in the search index (still opens by its key or an alias).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlisted: bool,
    /// Its tags, published beside its record (DHT salt "tags").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Tag>,
    /// Subnames: blog.<this site>.d opens the site whose key is the value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subs: BTreeMap<String, String>,
}

/// The node's own settings (node-settings.json).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeSettings {
    /// The alive signal: tell the network every N minutes (1, 5, 10, 30 or 60) that the sites are on and where; also at once
    /// when the address changes.
    pub publish_minutes: u32,
    /// VPN mode: publish only the address the network sees (the VPN's, when it carries all traffic); never ask the router and
    /// never publish this computer's own IPv6 addresses, which do not go through most VPNs.
    #[serde(default)]
    pub vpn: bool,
    /// Visit sites through another Grove node (the site sees that node's address, not this computer's).
    #[serde(default)]
    pub relay_visits: bool,
    /// Act as a relay for other people's visits (within limits).
    #[serde(default = "yes")]
    pub relay_for_others: bool,
    /// Private mode: visits go through Tor (three relays; slower).
    #[serde(default)]
    pub tor_visits: bool,
}

fn yes() -> bool {
    true
}

impl Default for NodeSettings {
    fn default() -> Self {
        NodeSettings { publish_minutes: 10, vpn: false, relay_visits: false, relay_for_others: true, tor_visits: false }
    }
}

pub struct Store {
    pub home: PathBuf,
    /// Held around each read-change-write of sites.json, aliases.json and next-site.txt, so two requests at once cannot
    /// undo each other's change.
    lock: std::sync::Mutex<()>,
}

/// A random hex word for temporary file names.
fn random_hex() -> String {
    random32()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Why a site's folder cannot be served, if it cannot: `/`, the user's home folder, or a folder that is, holds or sits
/// inside the node's own folder (where the words and keys are). All paths given already made absolute and real.
fn folder_refused(dir: &Path, node_home: &Path, user_home: Option<&Path>) -> Option<String> {
    if dir == Path::new("/") || user_home == Some(dir) {
        return Some(format!("{} cannot be a site's folder: it holds everything on this computer. Choose the folder of the site itself.", dir.display()));
    }
    if dir.starts_with(node_home) || node_home.starts_with(dir) {
        return Some(format!("{} cannot be a site's folder: it is or holds the node's own folder ({}), where its words and keys are.", dir.display(), node_home.display()));
    }
    None
}

/// Whether a backend address is a plain http:// address on this computer (a loopback IP, localhost or a *.localhost
/// name). The names are checked again when each request connects (they must turn into loopback addresses there too).
pub fn backend_local(backend: &str) -> bool {
    let Ok(u) = backend.parse::<hyper::Uri>() else { return false };
    if u.scheme_str() != Some("http") {
        return false;
    }
    let Some(host) = u.host() else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => host == "localhost" || host.ends_with(".localhost"),
    }
}

unsafe extern "C" {
    fn flock(fd: i32, op: i32) -> i32;
}
/// flock: an exclusive lock.
const LOCK_EX: i32 = 2;

/// The store's lock, held: the lock within this program and the lock on store.lock (see `Store::locked`).
struct StoreGuard<'a> {
    _mutex: std::sync::MutexGuard<'a, ()>,
    _file: Option<std::fs::File>,
}

impl Store {
    pub fn new(home: Option<PathBuf>) -> Result<Self> {
        let home = match home {
            Some(h) => h,
            None => PathBuf::from(std::env::var("HOME").context("HOME is not set")?).join(".grove"),
        };
        // The folder holds the words, keys and the API token: its owner alone may enter it. The node does not start if
        // that cannot be made so.
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&home)
            .with_context(|| format!("could not make the node's folder {}", home.display()))?;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("could not make the node's folder {} private to its owner", home.display()))?;
        if let Ok(rd) = std::fs::read_dir(&home) {
            for f in rd.flatten() {
                let mode = if f.path().is_dir() { 0o700 } else { 0o600 };
                let _ = std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(mode));
            }
        }
        Ok(Store { home, lock: std::sync::Mutex::new(()) })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.join(name)
    }

    /// The node's folder, made if it is missing (its owner alone may enter it).
    fn make_home(&self) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.home)?;
        Ok(())
    }

    /// Holds the store's lock while a change is read, made and written: the lock within this program, and an exclusive lock
    /// on store.lock in the node's folder, so the command line and the running node never change the store at once. Both
    /// are let go when the guard is dropped (closing the file lets go of its lock).
    fn locked(&self) -> StoreGuard<'_> {
        let mutex = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::fd::AsRawFd;
        let _ = self.make_home();
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).open(self.path("store.lock")).ok();
        if let Some(f) = &file {
            // Waits for the other program; a call cut short by a signal is tried again.
            loop {
                // SAFETY: flock only reads the number of a file this guard keeps open.
                if unsafe { flock(f.as_raw_fd(), LOCK_EX) } == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
        StoreGuard { _mutex: mutex, _file: file }
    }

    /// Writes a file of the node's folder whole or not at all: to a new temporary file (readable by the owner only), on
    /// the disk, then put in place, and the folder's change on the disk too. A crash leaves the old file or the new one.
    fn write_bytes(&self, name: &str, bytes: &[u8]) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        self.make_home()?;
        let tmp = self.path(&format!(".{name}.{}.{}.tmp", std::process::id(), random_hex()));
        let done = (|| -> Result<()> {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            std::io::Write::write_all(&mut f, bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, self.path(name))?;
            std::fs::File::open(&self.home)?.sync_all()?;
            Ok(())
        })();
        if done.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        done
    }

    /// The next site number to give (next-site.txt); 0 when there is none yet.
    fn next_saved(&self) -> u32 {
        std::fs::read_to_string(self.path("next-site.txt")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
    }

    /// Saves the recovery words once: written whole to a temporary file (the owner's only) and on the disk, then linked as
    /// phrase.txt, which fails if it is already there (an identity is never overwritten). A crash leaves no half-written
    /// phrase.txt.
    pub fn save_phrase(&self, phrase: &str) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        self.make_home()?;
        let tmp = self.path(&format!(".phrase.txt.{}.{}.tmp", std::process::id(), random_hex()));
        let done = (|| -> Result<()> {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            std::io::Write::write_all(&mut f, phrase.as_bytes())?;
            f.sync_all()?;
            std::fs::hard_link(&tmp, self.path("phrase.txt")).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    anyhow::anyhow!("an identity already exists here")
                } else {
                    anyhow::Error::from(e)
                }
            })?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&tmp);
        done?;
        std::fs::File::open(&self.home)?.sync_all()?;
        Ok(())
    }

    /// Signing out: this computer forgets the identity (the 24 words) and the sites made from it. Aliases and settings stay
    /// (they belong to whoever uses this computer, not to the identity). The same words bring the sites' addresses back
    /// anywhere; a backup file brings back their names, folders, tags and CNAMEs.
    pub fn forget_identity(&self) -> Result<()> {
        let _guard = self.locked();
        for f in ["phrase.txt", "sites.json", "next-site.txt"] {
            match std::fs::remove_file(self.path(f)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        std::fs::File::open(&self.home)?.sync_all()?;
        Ok(())
    }

    /// The window's key to the node's API, made once (readable by the owner only).
    pub fn api_token(&self) -> Result<String> {
        let path = self.path("api-token");
        if let Ok(t) = std::fs::read_to_string(&path) {
            if t.trim().len() >= 32 {
                return Ok(t.trim().to_string());
            }
        }
        use std::io::Read;
        let mut bytes = [0u8; 24];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.write_bytes("api-token", token.as_bytes())?;
        Ok(token)
    }

    /// This node's two ports: (site port, DHT port). Picked at random the first time and kept (ports.txt), since a port
    /// every Grove shared would be one port to block. Checked at every start: if another program has taken one since, a new
    /// free one is picked for it (and kept), so the node always starts.
    pub fn ports(&self) -> (u16, u16) {
        let saved: Vec<u16> = std::fs::read_to_string(self.path("ports.txt")).unwrap_or_default()
            .split_whitespace().filter_map(|x| x.parse().ok()).collect();
        let (mut site, mut dht) = match saved[..] {
            [a, b] if a > 1024 && b > 1024 && a != b => (a, b),
            _ => (0, 0),
        };
        let before = (site, dht);
        if site == 0 || !port_free(site, true) {
            site = pick_port(true, &[dht]);
        }
        if dht == 0 || !port_free(dht, false) {
            dht = pick_port(false, &[site]);
        }
        if (site, dht) != before {
            if before.0 != 0 {
                println!("A port this node used is taken by another program now; it moved to {site} (sites) and {dht} (DHT).");
            }
            let _ = self.write_bytes("ports.txt", format!("{site} {dht}").as_bytes());
        }
        (site, dht)
    }

    /// This node's own random id (for its place in the search index), made once.
    pub fn node_id(&self) -> [u8; 32] {
        if let Ok(b) = std::fs::read(self.path("node-id")) {
            if let Ok(id) = b.as_slice().try_into() {
                return id;
            }
        }
        let id = random32();
        let _ = self.write_bytes("node-id", &id);
        id
    }

    /// Nodes the owner added by hand (Settings: Add a node): `IP:port`, `[IPv6]:port` or `name:port`, joined through first.
    pub fn my_nodes(&self) -> Vec<String> {
        std::fs::read_to_string(self.path("my-nodes.txt")).unwrap_or_default().lines()
            .map(str::trim).filter(|l| check_node(l).is_ok()).map(str::to_string).collect()
    }

    pub fn set_my_nodes(&self, nodes: &[String]) -> Result<()> {
        self.write_bytes("my-nodes.txt", nodes.join("\n").as_bytes())
    }

    pub fn phrase(&self) -> Result<String> {
        std::fs::read_to_string(self.path("phrase.txt")).context("no identity yet: run `grove-node init` first")
    }

    fn read<T: for<'a> Deserialize<'a> + Default>(&self, name: &str) -> Result<T> {
        match std::fs::read(self.path(name)) {
            Ok(b) => Ok(serde_json::from_slice(&b).with_context(|| format!("{name} is not valid"))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        self.write_bytes(name, &serde_json::to_vec_pretty(value)?)
    }

    pub fn settings(&self) -> NodeSettings {
        std::fs::read(self.path("node-settings.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save_settings(&self, s: &NodeSettings) -> Result<()> {
        let _g = self.locked();
        self.write("node-settings.json", s)
    }

    pub fn sites(&self) -> Result<Vec<Site>> {
        self.read("sites.json")
    }

    /// A site's folder (made absolute and real) or backend, checked; the one check for the window, the command line and
    /// restore. A folder is never `/`, the home folder, or the node's own folder or one around or inside it; a backend is
    /// always on this computer.
    fn place(&self, dir: Option<&Path>, backend: Option<&str>) -> Result<(Option<PathBuf>, Option<String>)> {
        let dir = match dir {
            Some(d) => match std::fs::canonicalize(d) {
                Ok(full) if full.is_dir() => {
                    let node_home = std::fs::canonicalize(&self.home).unwrap_or_else(|_| self.home.clone());
                    let user_home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
                    if let Some(why) = folder_refused(&full, &node_home, user_home.as_deref()) {
                        bail!("{why}");
                    }
                    Some(full)
                }
                _ => bail!("There is no folder at {}.", d.display()),
            },
            None => None,
        };
        if let Some(b) = backend {
            if !backend_local(b) {
                bail!("The server must be on this computer: http://127.0.0.1:port, http://[::1]:port or http://localhost:port.");
            }
        }
        Ok((dir, backend.map(str::to_string)))
    }

    pub fn add_site(&self, name: &str, dir: Option<&Path>, backend: Option<&str>, tags: Vec<Tag>) -> Result<Site> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        if sites.iter().any(|s| s.name == name) {
            bail!("a site named {name} already exists");
        }
        // A removed site's key is never given to a new site: the next number only grows.
        let index = sites.iter().map(|s| s.index + 1).max().unwrap_or(0).max(self.next_saved());
        let (dir, backend) = self.place(dir, backend)?;
        self.write_bytes("next-site.txt", (index + 1).to_string().as_bytes())?;
        let site = Site { name: name.to_string(), index, dir, backend, off: false, unlisted: false, tags, subs: BTreeMap::new() };
        sites.push(site.clone());
        self.write("sites.json", &sites)?;
        Ok(site)
    }

    /// Changes a site's name and what it serves; its address (key) stays.
    pub fn edit_site(&self, name: &str, new_name: &str, dir: Option<&Path>, backend: Option<&str>, tags: Vec<Tag>) -> Result<Site> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        if new_name != name && sites.iter().any(|s| s.name == new_name) {
            bail!("a site named {new_name} already exists");
        }
        let (dir, backend) = self.place(dir, backend)?;
        let s = sites.iter_mut().find(|s| s.name == name).with_context(|| format!("no site is named {name}"))?;
        s.name = new_name.to_string();
        s.dir = dir;
        s.backend = backend;
        s.tags = tags;
        let site = s.clone();
        self.write("sites.json", &sites)?;
        Ok(site)
    }

    /// Lists a site in Explore and search, or not.
    pub fn set_listed(&self, name: &str, listed: bool) -> Result<()> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        let s = sites.iter_mut().find(|s| s.name == name).with_context(|| format!("no site is named {name}"))?;
        s.unlisted = !listed;
        self.write("sites.json", &sites)
    }

    /// Turns a site off (not served; its record says it is off) or on again.
    pub fn set_off(&self, name: &str, off: bool) -> Result<Site> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        let s = sites.iter_mut().find(|s| s.name == name).with_context(|| format!("no site is named {name}"))?;
        s.off = off;
        let site = s.clone();
        self.write("sites.json", &sites)?;
        Ok(site)
    }

    /// Keeps the counter of site numbers at least `next` (no key is ever given twice). Called with the lock held.
    fn raise_next(&self, next: u32) -> Result<()> {
        if next > self.next_saved() {
            self.write_bytes("next-site.txt", next.to_string().as_bytes())?;
        }
        Ok(())
    }

    /// Everything this computer keeps about the sites, except the words: a file to save (like a wallet file).
    pub fn backup(&self, ids: Vec<String>) -> Result<serde_json::Value> {
        let sites = self.sites()?;
        let next = self.next_saved();
        Ok(serde_json::json!({
            "grove_backup": 1,
            "made_at": crate::status::now(),
            "note": "Grove backup: your sites, aliases and settings. It holds no secret; your 24 words are not in it.",
            "sites": sites,
            "ids": ids,
            "aliases": self.aliases()?,
            "settings": self.settings(),
            "next_site": next,
        }))
    }

    /// Puts back what a backup has and this computer lacks (a site already here, by its number, stays as it is).
    /// `id_of(index)` is the key the current words give that number: a backup of other words is refused.
    pub fn restore(&self, b: &serde_json::Value, id_of: impl Fn(u32) -> Option<String>) -> Result<(usize, usize)> {
        if b["grove_backup"].as_u64() != Some(1) {
            bail!("This is not a Grove backup file.");
        }
        let theirs: Vec<Site> = serde_json::from_value(b["sites"].clone()).context("The backup's sites are not readable.")?;
        let ids: Vec<String> = serde_json::from_value(b["ids"].clone()).unwrap_or_default();
        if ids.len() != theirs.len() || theirs.len() > 1000 {
            bail!("This backup is not complete.");
        }
        for (s, id) in theirs.iter().zip(ids.iter()) {
            if id_of(s.index).as_deref() != Some(id.as_str()) {
                bail!("This backup belongs to different 24 words.");
            }
        }
        // A backup file may come from anyone: every site in it is checked as if typed by hand, a server must be on this
        // computer, and every restored site starts turned off, so nothing goes online until its owner switches it on.
        let label_ok = |x: &str| !x.is_empty() && x.len() <= 40 && !x.starts_with('-') && x.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        let name_ok = |x: &str| !x.trim().is_empty() && x.chars().count() <= 40 && !x.chars().any(char::is_control);
        let mut theirs = theirs;
        for s in theirs.iter_mut() {
            if !name_ok(&s.name) {
                bail!("A site in this backup has no proper name.");
            }
            s.tags = check_tags(std::mem::take(&mut s.tags))?;
            s.subs.retain(|k, v| label_ok(k) && k.len() != 52 && crate::keys::key_from(v).is_some());
            // The same check as a site typed by hand; a folder or server that does not pass is dropped, and the site waits
            // for one (Edit).
            let dir = s.dir.take();
            let backend = s.backend.take();
            if let Some(d) = dir {
                if let Ok((d, _)) = self.place(Some(&d), None) {
                    s.dir = d;
                }
            }
            if s.dir.is_none() {
                if let Some(b) = backend {
                    if let Ok((_, b)) = self.place(None, Some(&b)) {
                        s.backend = b;
                    }
                }
            }
            s.off = true;
        }
        let _g = self.locked();
        let mut sites = self.sites()?;
        let mut added = 0;
        for mut s in theirs {
            // A site here that still waits for its folder or server takes the backup's version.
            if let Some(pos) = sites.iter().position(|x| x.index == s.index) {
                if sites[pos].dir.is_some() || sites[pos].backend.is_some() {
                    continue;
                }
                sites.remove(pos);
            }
            while sites.iter().any(|x| x.name == s.name) {
                s.name.push_str("-2");
            }
            if !name_ok(&s.name) {
                bail!("A site in this backup has a name too long to keep beside one here ({}). Rename one of them first.", s.name);
            }
            // A folder this computer does not have: the site waits for one (Edit).
            if s.dir.as_ref().is_some_and(|d| !d.is_dir()) {
                s.dir = None;
            }
            self.raise_next(s.index + 1)?;
            sites.push(s);
            added += 1;
        }
        sites.sort_by_key(|s| s.index);
        self.write("sites.json", &sites)?;
        let mut aliases = self.read_aliases()?;
        let mut new_aliases = 0;
        if let Ok(theirs) = serde_json::from_value::<BTreeMap<String, String>>(b["aliases"].clone()) {
            for (a, k) in theirs {
                let name = crate::keys::ending_of(&a).map(|e| &a[..a.len() - e.len() - 1]);
                if !aliases.contains_key(&a) && name.is_some_and(|n| label_ok(n) && n.len() != 52) && crate::keys::key_from(&k).is_some() {
                    aliases.insert(a, k);
                    new_aliases += 1;
                }
            }
        }
        self.write("aliases.json", &aliases)?;
        if let Some(n) = b["next_site"].as_u64().filter(|n| *n < 1_000_000) {
            self.raise_next(n as u32)?;
        }
        Ok((added, new_aliases))
    }

    pub fn remove_site(&self, name: &str) -> Result<Site> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        let site = sites.iter().find(|s| s.name == name).cloned().with_context(|| format!("no site is named {name}"))?;
        sites.retain(|s| s.name != name);
        self.write("sites.json", &sites)?;
        Ok(site)
    }

    /// Sets (or with `key` None, removes) a subname of one of this computer's sites.
    pub fn set_sub(&self, site: &str, sub: &str, key: Option<&str>) -> Result<()> {
        let _g = self.locked();
        let mut sites = self.sites()?;
        let s = sites.iter_mut().find(|s| s.name == site).with_context(|| format!("no site is named {site}"))?;
        match key {
            Some(k) => {
                if !s.subs.contains_key(sub) && s.subs.len() >= 12 {
                    bail!("A site has at most 12 subnames.");
                }
                s.subs.insert(sub.to_string(), k.to_string());
            }
            None => {
                if s.subs.remove(sub).is_none() {
                    bail!("{site} has no subname {sub}");
                }
            }
        }
        self.write("sites.json", &sites)
    }

    pub fn remove_alias(&self, alias: &str) -> Result<()> {
        let _g = self.locked();
        let mut all = self.read_aliases()?;
        if all.remove(alias).is_none() {
            bail!("no alias is named {alias}");
        }
        self.write("aliases.json", &all)
    }

    /// The aliases, each with its ending (blog.d, blog.dec).
    pub fn aliases(&self) -> Result<BTreeMap<String, String>> {
        self.read_aliases()
    }

    fn read_aliases(&self) -> Result<BTreeMap<String, String>> {
        self.read("aliases.json")
    }

    pub fn set_alias(&self, alias: &str, id: &str) -> Result<()> {
        let _g = self.locked();
        let mut all = self.read_aliases()?;
        all.insert(alias.to_string(), id.to_string());
        self.write("aliases.json", &all)
    }

    /// Renames an alias and/or points it to another key.
    pub fn edit_alias(&self, alias: &str, new_alias: &str, id: &str) -> Result<()> {
        let _g = self.locked();
        let mut all = self.read_aliases()?;
        if all.remove(alias).is_none() {
            bail!("no alias is named {alias}");
        }
        if new_alias != alias && all.contains_key(new_alias) {
            bail!("the alias {new_alias} already exists");
        }
        all.insert(new_alias.to_string(), id.to_string());
        self.write("aliases.json", &all)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn node_addresses() {
        use super::check_node;
        assert_eq!(check_node(" 203.0.113.5:6881 ").unwrap(), "203.0.113.5:6881");
        assert_eq!(check_node("[2001:db8::1]:6881").unwrap(), "[2001:db8::1]:6881");
        assert_eq!(check_node("Node.Example.org:6881").unwrap(), "node.example.org:6881");
        assert!(check_node("203.0.113.5").is_err());
        assert!(check_node("x:0").is_err());
        assert!(check_node("a b:1").is_err());
    }

    #[test]
    fn site_folders_never_hold_the_node() {
        use super::folder_refused;
        use std::path::Path;
        let node = Path::new("/home/u/.grove");
        let home = Some(Path::new("/home/u"));
        assert!(folder_refused(Path::new("/"), node, home).is_some());
        assert!(folder_refused(Path::new("/home/u"), node, home).is_some());
        assert!(folder_refused(Path::new("/home"), node, home).is_some());
        assert!(folder_refused(node, node, home).is_some());
        assert!(folder_refused(Path::new("/home/u/.grove/explore"), node, home).is_some());
        assert!(folder_refused(Path::new("/home/u/site"), node, home).is_none());
        assert!(folder_refused(Path::new("/home/u/.grove-site"), node, home).is_none());
    }

    #[test]
    fn backends_stay_on_this_computer() {
        use super::backend_local;
        for ok in ["http://127.0.0.1:8000", "http://[::1]:8000/x/", "http://localhost:3000", "http://app.localhost:80", "http://127.5.0.1"] {
            assert!(backend_local(ok), "{ok}");
        }
        for no in ["https://127.0.0.1:8000", "http://10.0.0.1:80", "http://example.com", "http://localhost.example.com", "127.0.0.1:80"] {
            assert!(!backend_local(no), "{no}");
        }
    }

    #[test]
    fn tag_floods_refused_at_once() {
        let many: Vec<super::Tag> = (0..20_000).map(|i| super::Tag { name: format!("t{i}"), color: String::new() }).collect();
        let t = std::time::Instant::now();
        assert!(super::check_tags(many).is_err());
        assert!(t.elapsed() < std::time::Duration::from_millis(5));
    }
}

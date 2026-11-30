//! grove-node: Grove's node. Your computer is your server: it serves your own sites, publishes where it can
//! be reached (signed by each site's key, in the BitTorrent Mainline DHT), and opens other people's sites straight from their
//! computers through a local gateway. No company, no server, no domain registrar in between.

mod dns;
mod explore;
mod gateway;
mod https;
mod keys;
mod lan;
mod net;
mod quic;
mod reach;
mod relay;
mod records;
mod serve;
mod status;
mod stress;
mod store;
mod tor;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use http_body_util::BodyExt;
use std::path::PathBuf;
use std::sync::Arc;

pub type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

pub fn boxed<B>(body: B) -> Body
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    body.map_err(Into::into).boxed_unsync()
}

pub fn text(status: hyper::StatusCode, message: &str) -> hyper::Response<Body> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(boxed(http_body_util::Full::new(Bytes::from(message.to_string()))))
        .unwrap()
}

#[derive(Parser)]
#[command(name = "grove-node", about = "Grove's node: your computer is your server")]
struct Cli {
    /// The node's folder (default ~/.grove).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make your identity: a new 24-word phrase (or restore one with --phrase).
    Init {
        #[arg(long)]
        phrase: Option<String>,
    },
    /// Your sites on this computer.
    Site {
        #[command(subcommand)]
        action: SiteAction,
    },
    /// Readable names you give to other people's keys.
    Alias {
        #[command(subcommand)]
        action: AliasAction,
    },
    /// Run the node: serve your sites, publish where they are, and open the gateway.
    Run {
        /// The public port your sites answer on (forward it on your router if you are behind one). Default: one picked at
        /// random the first time and kept (ports.txt in the node's folder), with the DHT's own port.
        #[arg(long)]
        port: Option<u16>,
        /// The local gateway's port (http://localhost:PORT).
        #[arg(long, default_value_t = 7777)]
        gateway: u16,
        /// Addresses to publish (ip:port); default: your public IPv4 as the DHT sees it, with --port.
        #[arg(long = "public-addr")]
        public_addr: Vec<std::net::SocketAddr>,
        /// DHT nodes to start from (host:port); default: the public Mainline DHT.
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Do not ask the router (UPnP) to forward the port or open its IPv6 firewall.
        #[arg(long)]
        no_upnp: bool,
        /// Testing only: the HTTPS port (443 by default).
        #[arg(long, hide = true, default_value_t = 443)]
        https_port: u16,
        /// Testing only: open other sites by hole punching even when a direct connection would work.
        #[arg(long, hide = true)]
        force_punch: bool,
        /// For testing on one computer: loopback and home-network addresses count as reachable (several nodes, each with its own
        /// --home, --port, --gateway and --public-addr 127.0.0.1:<port>, against `grove-node testnet`).
        #[arg(long)]
        allow_local: bool,
        /// Testing only: no work on search postings and no limits per address (to measure the node's own capacity).
        #[arg(long, hide = true)]
        test_open: bool,
        /// Testing only: this node's DHT on this address of the computer (127.0.0.2, 127.0.0.3…: many "computers" on one).
        #[arg(long, hide = true)]
        bind_ip: Option<std::net::Ipv4Addr>,
        /// Testing only: "test" runs this node on the test network (its own magic bytes), never mixing with mainnet.
        #[arg(long, hide = true)]
        network: Option<String>,
        /// Testing only: never use BitTorrent's start-up servers, only the saved lists of nodes.
        #[arg(long, hide = true)]
        no_default_bootstrap: bool,
    },
    /// Once per computer, as root (the window runs it with pkexec): send .dec names to this node and let it use port 80, so
    /// sites open as http://<name>.dec/ in any browser. --undo takes it all back.
    SetupDec {
        /// When a web server already uses port 80: add a rule to it (nginx or apache) that passes .dec to the node's gateway.
        #[arg(long)]
        forward: Option<String>,
        /// The gateway's port, for --forward.
        #[arg(long, default_value_t = 7777)]
        gateway_port: u16,
        #[arg(long)]
        undo: bool,
    },
    /// Once per computer, as root (the window runs it with pkexec): trust the node's .dec-only authority in this computer's list,
    /// and let the node's program use ports 80 and 443. --undo takes it back.
    SetupHttps {
        /// The authority's key (grove-ca.key in the node's folder); the certificate is made from it here.
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        undo: bool,
    },
    /// Testing only: a load test of a node on a private network, from N made-up sites.
    #[command(hide = true)]
    Stress {
        /// The node's site port (its "explore" name answers there).
        #[arg(long)]
        target: std::net::SocketAddr,
        #[arg(long, default_value_t = 1_000_000)]
        sites: u64,
        #[arg(long, default_value_t = 32)]
        conns: usize,
        /// The node's gateway port, for probes.
        #[arg(long)]
        gateway: u16,

        #[arg(long)]
        /// The node's process id, for its memory.
        pid: u32,
        /// A real site of the node, visited during the load.
        #[arg(long)]
        site: String,
    },
    /// Testing only: a network load test: made-up sites posted the way owners post (to the nodes holding each word), then
    /// searches the way nodes search, against a private network of many nodes.
    #[command(hide = true)]
    StressNet {
        #[arg(long)]
        bootstrap: Vec<String>,
        #[arg(long)]
        sites: u64,
        #[arg(long, default_value_t = 48)]
        conns: usize,
        /// A file listing the nodes' process ids (for their memory).
        #[arg(long)]
        pids: PathBuf,
    },
    /// A private DHT on this computer, for testing nodes without the Internet; prints its bootstrap address.
    Testnet {
        #[arg(long, default_value_t = 8)]
        nodes: usize,
    },
}

#[derive(Subcommand)]
enum SiteAction {
    /// Add a site: a folder of files (--dir) or a local backend that answers every request (--backend http://127.0.0.1:8000).
    Add {
        name: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        backend: Option<String>,
    },
    /// List your sites and their addresses.
    List,
}

#[derive(Subcommand)]
enum AliasAction {
    /// Give a key a readable name: `grove-node alias add shop.d <key>`, then open http://shop.d.localhost:7777.
    Add { alias: String, key: String },
    List,
}

/// Where Brave, Chrome and Chromium read their managed policies on Linux.
const POLICY_DIRS: [&str; 3] = ["/etc/brave/policies/managed", "/etc/opt/chrome/policies/managed", "/etc/chromium/policies/managed"];

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

/// The program that runs now (as root, through pkexec): the one that may use ports 80, 443 and the name server's port. Never a
/// path given on the command line, which could be swapped for a link to another program while the password is asked.
fn this_program() -> Result<std::path::PathBuf> {
    let me = std::fs::canonicalize("/proc/self/exe").context("could not find this program")?;
    // A program built by the person who asked (pkexec says who): only they may run it, so no other user of this computer
    // gets its permission to use those ports. A program installed for everyone (owned by root) is left as it is.
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let asker: Option<u32> = std::env::var("PKEXEC_UID").ok().and_then(|u| u.parse().ok());
    let owner = std::fs::metadata(&me)?.uid();
    if owner != 0 {
        if asker.is_some_and(|a| a != owner) {
            bail!("{} belongs to another user", me.display());
        }
        let _ = std::fs::set_permissions(&me, std::fs::Permissions::from_mode(0o700));
    }
    Ok(me)
}

fn allow_ports(run: &dyn Fn(&str, &[&str]) -> bool) -> Result<()> {
    let me = this_program()?;
    if !run("setcap", &["cap_net_bind_service=+ep", &me.display().to_string()]) {
        bail!("could not let {} use ports 80 and 443", me.display());
    }
    Ok(())
}


/// System files are for everyone to read (systemd-resolved, the browsers, update-ca-certificates), unlike the node's own.
fn system_umask() {
    unsafe extern "C" {
        fn umask(mask: u32) -> u32;
    }
    unsafe { umask(0o022) };
}

fn setup_https(ca: Option<&std::path::Path>, undo: bool) -> Result<()> {
    system_umask();
    use std::process::Command as Cmd;
    let run = |cmd: &str, args: &[&str]| Cmd::new(cmd).args(args).status().map(|s| s.success()).unwrap_or(false);
    if undo {
        let mut failed = Vec::new();
        for (file, update) in https::SYSTEM_FILES {
            if std::fs::remove_file(file).is_ok() && !run(update, &[]) {
                failed.push(update);
            }
        }
        for dir in POLICY_DIRS {
            let _ = std::fs::remove_file(format!("{dir}/grove.json"));
            // The policy folders go too when nothing else is in them.
            let _ = std::fs::remove_dir(dir);
            let _ = std::fs::remove_dir(std::path::Path::new(dir).parent().unwrap_or(std::path::Path::new("/nonexistent")));
        }
        if !failed.is_empty() {
            bail!("the authority's file was removed, but {} failed, so some programs may still trust it until it runs", failed.join(" and "));
        }
        // The names setup still needs the ports: then the program keeps its permission.
        if !std::path::Path::new(dns::SETUP_FILE).exists() {
            let _ = Cmd::new("setcap").arg("-r").arg(this_program()?).status();
        }
        println!("The .dec authority is no longer trusted by this computer.");
        return Ok(());
    }
    // Testing only: GROVE_TEST_ROOT puts every file under that folder and skips the system commands (no root needed).
    let as_root = std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(2) == Some("0"))).unwrap_or(true);
    let test_root = std::env::var("GROVE_TEST_ROOT").ok().filter(|_| !as_root);
    let at = |p: &str| match &test_root { Some(r) => format!("{r}{p}"), None => p.to_string() };
    let run = |cmd: &str, args: &[&str]| test_root.is_some() || run(cmd, args);
    let me = if test_root.is_none() { Some(this_program()?) } else { None };
    // --ca is the authority's KEY file (grove-ca.key). The certificate is made here, as root, from that key with the .d
    // and .dec limits written in by this code: whatever is in the user's folder, only a certificate limited to .d and .dec can
    // ever be trusted.
    let ca = ca.ok_or_else(|| anyhow::anyhow!("--ca is needed"))?;
    let key = std::fs::read(ca)?;
    let pem = https::ca_pem_from_key(&key)?;
    use rustls::pki_types::pem::PemObject;
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()).next()
        .ok_or_else(|| anyhow::anyhow!("the certificate could not be made"))??;
    // This computer's own list (curl and other programs), then Brave's, Chrome's and Chromium's policies.
    let (file, update) = if test_root.is_some() { https::SYSTEM_FILES[0] } else {
        https::system_file().ok_or_else(|| anyhow::anyhow!("this computer has no known place for trusted authorities"))?
    };
    let system_file = at(file);
    // Anything below that fails takes back what was written, so the computer never looks set up when it is not.
    let undo_written = |system_file: &str| {
        if std::fs::remove_file(system_file).is_ok() {
            run(update, &[]);
        }
        for dir in POLICY_DIRS {
            let _ = std::fs::remove_file(format!("{}/grove.json", at(dir)));
        }
    };
    let written = (|| -> Result<()> {
    std::fs::create_dir_all(std::path::Path::new(&system_file).parent().unwrap())?;
    std::fs::write(&system_file, &pem)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&system_file, std::fs::Permissions::from_mode(0o644));
    }
    if !run(update, &[]) {
        bail!("{update} could not add Grove's authority to this computer's list");
    }
    let b64 = base64(der.as_ref());
    for dir in POLICY_DIRS {
        let dir = at(dir);
        // Folders made here are readable by the browsers; an admin's own folder keeps its permissions.
        if !std::path::Path::new(&dir).exists() {
            std::fs::create_dir_all(&dir)?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        }
        std::fs::write(format!("{dir}/grove.json"), format!("{{\n  \"CACertificates\": [\"{b64}\"]\n}}\n"))?;
    }
    if let Some(me) = &me {
        if !run("setcap", &["cap_net_bind_service=+ep", &me.display().to_string()]) {
            bail!("could not let {} use ports 80 and 443", me.display());
        }
    }
    Ok(())
    })();
    if let Err(e) = written {
        undo_written(&system_file);
        return Err(e);
    }
    println!("https://<name>.dec/ is set up. Restart your browser.");
    Ok(())
}

const NGINX_FILE: &str = "/etc/nginx/conf.d/grove.conf";
/// Named to sort last, so it is never Apache's first (default) site.
const APACHE_FILE: &str = "/etc/apache2/sites-available/zz-grove.conf";

/// systemd-resolved sends every .d and .dec question to the node's name server (127.0.0.1, port dns::PORT) and nothing else.
/// Then either the node's program may listen on port 80 itself, or (`forward`) the web server already on port 80 gets one rule
/// passing every .d and .dec address, from this computer only, to the node's sites-only port (the gateway's port + 1, which has
/// no API), and serves everything else as before.
fn setup_dec(forward: Option<&str>, gateway_port: u16, undo: bool) -> Result<()> {
    system_umask();
    use std::process::Command as Cmd;
    let run = |cmd: &str, args: &[&str]| Cmd::new(cmd).args(args).status().map(|s| s.success()).unwrap_or(false);
    if undo {
        let _ = std::fs::remove_file(dns::SETUP_FILE);
        if !https::system_trusts() {
            let _ = Cmd::new("setcap").arg("-r").arg(this_program()?).status();
        }
        if std::fs::remove_file(NGINX_FILE).is_ok() {
            run("systemctl", &["reload", "nginx"]);
        }
        if std::path::Path::new(APACHE_FILE).exists() {
            run("a2dissite", &["-q", "zz-grove"]);
            let _ = std::fs::remove_file(APACHE_FILE);
            run("systemctl", &["reload", "apache2"]);
        }
        if !run("systemctl", &["restart", "systemd-resolved"]) {
            bail!("could not restart systemd-resolved");
        }
        println!(".dec names are switched off.");
        return Ok(());
    }
    let sites_port = gateway_port.checked_add(1).ok_or_else(|| anyhow::anyhow!("the gateway's port is too high"))?;
    if !run("systemctl", &["is-active", "--quiet", "systemd-resolved"]) {
        bail!("systemd-resolved is not running on this computer, so .d and .dec names cannot be sent to Grove; sites still open \
            as http://<name>.localhost:{gateway_port}/");
    }
    if forward == Some("apache") && !std::path::Path::new(APACHE_FILE).parent().is_some_and(|d| d.is_dir()) {
        bail!("this computer's Apache keeps its sites elsewhere; add the rule by hand (every *.d and *.dec to \
            http://127.0.0.1:{sites_port}, keeping Host, from this computer only)");
    }
    // Switching how names arrive: the other web server's Grove rule goes.
    if forward != Some("nginx") && std::fs::remove_file(NGINX_FILE).is_ok() {
        run("systemctl", &["reload", "nginx"]);
    }
    if forward != Some("apache") && std::path::Path::new(APACHE_FILE).exists() {
        run("a2dissite", &["-q", "zz-grove"]);
        let _ = std::fs::remove_file(APACHE_FILE);
        run("systemctl", &["reload", "apache2"]);
    }
    match forward {
        None => {}
        Some("nginx") => {
            // Grove's rule must never become nginx's default for port 80 (then it would answer every unknown name): some
            // other server must already say default_server.
            let config = Cmd::new("nginx").arg("-T").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
            let default80 = config.lines().map(str::trim).any(|l| {
                let mut words = l.trim_end_matches(';').split_whitespace();
                words.next() == Some("listen") && words.next().is_some_and(|t| t == "80" || t.ends_with(":80"))
                    && words.any(|w| w == "default_server")
            });
            if !default80 {
                bail!("nginx has no default server for port 80, so Grove's rule could become it. Add default_server to your main \
                    server's listen 80 line, or add the rule by hand (every *.d and *.dec to http://127.0.0.1:{sites_port}, keeping Host)");
            }
            std::fs::write(NGINX_FILE, format!(
"# Grove: every .d and .dec address, asked from this computer, goes to the Grove node here; nginx serves everything else as
# before (this server is chosen by name only).
server {{
    listen 80;
    server_name .d .dec;
    allow 127.0.0.1;
    deny all;
    location / {{
        proxy_pass http://127.0.0.1:{sites_port};
        proxy_set_header Host $host;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_buffering off;
        proxy_read_timeout 1h;
        client_max_body_size 0;
    }}
}}
"))?;
            if !run("nginx", &["-t", "-q"]) {
                let _ = std::fs::remove_file(NGINX_FILE);
                bail!("nginx refused the new rule, so nothing was changed");
            }
            run("systemctl", &["reload", "nginx"]);
        }
        Some("apache") => {
            std::fs::write(APACHE_FILE, format!(
"# Grove: every .d and .dec address, asked from this computer, goes to the Grove node here; Apache serves everything else as
# before (this site is chosen by name only).
<VirtualHost *:80>
    ServerName dec
    ServerAlias *.dec *.d
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:{sites_port}/ upgrade=websocket
    ProxyPassReverse / http://127.0.0.1:{sites_port}/
    <Location />
        Require local
    </Location>
</VirtualHost>
"))?;
            run("a2enmod", &["-q", "proxy", "proxy_http"]);
            run("a2ensite", &["-q", "zz-grove"]);
            if !run("apache2ctl", &["-t"]) {
                run("a2dissite", &["-q", "zz-grove"]);
                let _ = std::fs::remove_file(APACHE_FILE);
                bail!("Apache refused the new rule, so nothing was changed");
            }
            run("systemctl", &["reload", "apache2"]);
        }
        Some(other) => bail!("Grove cannot add a rule to {other} by itself"),
    }
    // The node's program answers the names (a port below 1024) and, unless a web server forwards, port 80.
    allow_ports(&run)?;
    // Last, once the rest worked: the names go to the node.
    std::fs::create_dir_all("/etc/systemd/resolved.conf.d")?;
    std::fs::write(dns::SETUP_FILE, format!(
        "# Grove: .d and .dec names are answered by the Grove node on this computer.\n[Resolve]\nDNS=127.0.0.1:{}\nDomains=~d ~dec\n",
        dns::PORT))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dns::SETUP_FILE, std::fs::Permissions::from_mode(0o644));
    }
    if !run("systemctl", &["restart", "systemd-resolved"]) {
        let _ = std::fs::remove_file(dns::SETUP_FILE);
        bail!("could not restart systemd-resolved");
    }
    println!(".dec names are set up.");
    Ok(())
}

fn site_id(phrase: &str, index: u32) -> Result<(String, [u8; 32])> {
    let secret = keys::site_secret(phrase, index)?;
    Ok((keys::encode_id(&keys::public_key(&secret)), secret))
}

#[tokio::main]
async fn main() -> Result<()> {
    // Everything this program creates (the node's folder and its files) is its owner's alone.
    unsafe extern "C" {
        fn umask(mask: u32) -> u32;
    }
    unsafe { umask(0o077) };
    let cli = Cli::parse();
    // The setups run as root and need no node folder (none is made for root).
    match &cli.command {
        Command::SetupHttps { ca, undo } => return setup_https(ca.as_deref(), *undo),
        Command::SetupDec { forward, gateway_port, undo } => return setup_dec(forward.as_deref(), *gateway_port, *undo),
        _ => {}
    }
    let store = Arc::new(store::Store::new(cli.home)?);
    match cli.command {
        Command::Init { phrase } => {
            let phrase = match phrase {
                Some(p) => {
                    keys::site_secret(&p, 0)?;
                    p.trim().to_string()
                }
                None => keys::new_phrase()?,
            };
            store.save_phrase(&phrase)?;
            println!("Your identity is ready. Write these 24 words down and keep them secret:\n\n  {phrase}\n");
            println!("They are the only way to restore your sites. They are saved in {}", store.home.join("phrase.txt").display());
        }
        Command::Site { action: SiteAction::Add { name, dir, backend } } => {
            if dir.is_some() == backend.is_some() {
                bail!("give a folder with --dir or a backend with --backend (one of them)");
            }
            let phrase = store.phrase()?;
            let site = store.add_site(&name, dir.as_deref(), backend.as_deref(), vec![])?;
            let (id, _) = site_id(&phrase, site.index)?;
            println!("{name} added. Its address:\n  {id}.d (or {id}.dec)\n  http://{id}.localhost:7777/ (through the gateway)");
        }
        Command::Site { action: SiteAction::List } => {
            let phrase = store.phrase()?;
            for s in store.sites()? {
                let (id, _) = site_id(&phrase, s.index)?;
                let what = s.dir.as_ref().map(|d| d.display().to_string()).or(s.backend.clone()).unwrap_or_default();
                println!("{}  {id}.d  ({what})", s.name);
            }
        }
        Command::Alias { action: AliasAction::Add { alias, key } } => {
            let Some(k) = keys::key_from(&key) else { bail!("that is not a site key (52 letters and digits)") };
            let key = keys::encode_id(&k);
            if keys::decode_id(&key).is_none() {
                bail!("that is not a site key (52 letters and digits)");
            }
            let alias = alias.to_ascii_lowercase();
            if keys::ending_of(&alias).is_none() {
                bail!("an alias ends in .d or .dec (blog.d)");
            }
            store.set_alias(&alias, &key)?;
            println!("{alias} → {key}\nOpen http://{alias}.localhost:7777/");
        }
        Command::Alias { action: AliasAction::List } => {
            for (a, id) in store.aliases()? {
                println!("{a} → {id}");
            }
        }
        Command::Testnet { nodes } => {
            let testnet = mainline::Testnet::builder(nodes).build()?;
            println!("A private DHT is running. Start nodes with:\n  --bootstrap {}", testnet.bootstrap.join(" --bootstrap "));
            let _keep = testnet;
            tokio::signal::ctrl_c().await?;
        }
        Command::Run { port, gateway: gport, public_addr, bootstrap, no_upnp, force_punch, https_port, allow_local, test_open, bind_ip, no_default_bootstrap, network } => {
            if network.as_deref() == Some("test") {
                net::use_testnet();
            }
            records::NO_DEFAULT_BOOTSTRAP.store(no_default_bootstrap, std::sync::atomic::Ordering::Relaxed);
            reach::ALLOW_LOCAL.store(allow_local, std::sync::atomic::Ordering::Relaxed);
            if test_open {
                explore::OPEN.store(true, std::sync::atomic::Ordering::Relaxed);
                explore::WORK_BITS.store(0, std::sync::atomic::Ordering::Relaxed);
                explore::MEMORY_BITS.store(0, std::sync::atomic::Ordering::Relaxed);
            }
            // DHT nodes known from the last run (dht-nodes.txt), so Grove does not depend on any start-up server.
            // And Grove nodes heard of through Explore (grove-nodes.txt): with these, Grove nodes can find each other even with no
            // BitTorrent computer left.
            let known_file = store.home.join("dht-nodes.txt");
            let grove_nodes_file = store.home.join("grove-nodes.txt");
            let read = |f: &std::path::Path, n: usize| -> Vec<String> { std::fs::read_to_string(f).unwrap_or_default().lines()
                .map(str::trim).filter(|l| l.parse::<std::net::SocketAddr>().is_ok()).take(n).map(str::to_string).collect() };
            // Nodes the owner added by hand come first.
            let mut known = store.my_nodes();
            known.extend(read(&grove_nodes_file, 200));
            known.extend(read(&known_file, 400));
            let (saved_port, dht_port) = store.ports();
            let port = port.unwrap_or(saved_port);
            let records = Arc::new(records::Records::start_at(&bootstrap, &known, bind_ip, dht_port)?);
            let hosting = Arc::new(serve::Hosting::default());
            hosting.load(&store)?;
            // The node's certificate is new at every start (never the same across restarts, networks or a VPN).
            let mut fresh = [0u8; 32];
            std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut fresh)?;
            hosting.set_node_cert(&fresh)?;
            for (name, secret) in hosting.keys() {
                println!("Serving {name}: {}.d", keys::encode_id(&keys::public_key(&secret)));
            }
            let status = Arc::new(status::Status::new());
            let republish = Arc::new(tokio::sync::Notify::new());
            // TLS on TCP and QUIC on UDP, both on `port`. The one UDP socket also visits other sites and punches.
            let ep = quic::endpoint(port, Some(serve::tls_config(hosting.clone(), true)?))?;
            tokio::spawn(serve::run(port, serve::tls_config(hosting.clone(), true)?, hosting.clone()));
            tokio::spawn(quic::serve(ep.clone(), hosting.clone()));
            // VPN mode and private visits apply from the first moment (before the gateway's own checks start).
            gateway::apply_modes(&store.settings());
            tokio::spawn(quic::punch_loop(ep.clone(), records.clone(), hosting.clone(), status.clone()));
            tokio::spawn(dns::run());
            // Visiting goes out from its own UDP port (random each start), not the one this node's sites answer on.
            let visit_ep = quic::endpoint(0, None)?;
            let visit_port = visit_ep.local_addr()?.port();
            let dialer = Arc::new(quic::Dialer::new(visit_ep, visit_port));
            let token = store.api_token()?;
            let ca = Arc::new(https::LocalCa::load(&store.home)?);
            let settings = Arc::new(std::sync::Mutex::new(store.settings()));
            let publish_now = Arc::new(tokio::sync::Notify::new());
            let explore = Arc::new(explore::Explore::new(store.home.clone(), status.clone()));
            let _ = hosting.explore.set(explore.clone());
            let _ = hosting.records.set(records.clone());
            let _ = hosting.settings.set(settings.clone());
            explore.dht_port.store(records.dht_port(), std::sync::atomic::Ordering::Relaxed);
            // Other Grove nodes on this home or office network, with no server (lan.rs).
            let lan = Arc::new(lan::Lan::default());
            let joined_locally = Arc::new(std::sync::atomic::AtomicBool::new(false));
            tokio::spawn(lan::run(lan.clone(), records.clone(), records.dht_port(), store.node_id(), bind_ip, settings.clone(), known.clone(), joined_locally.clone()));
            // Testing only: GROVE_SAVE_NODES_EVERY (seconds) saves the lists sooner, and also on a private network.
            let every: u64 = std::env::var("GROVE_SAVE_NODES_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
            if bootstrap.is_empty() || every != 300 {
                let (records, explore, file, dfile, lan, joined_locally) = (records.clone(), explore.clone(), known_file.clone(), grove_nodes_file.clone(), lan.clone(), joined_locally.clone());
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(every)).await;
                        let nodes = records.known_nodes();
                        // Not while joined only through local nodes (a local network could otherwise fill this list).
                        if nodes.len() >= 8 && !joined_locally.load(std::sync::atomic::Ordering::Relaxed) {
                            let _ = std::fs::write(&file, nodes.join("\n"));
                        }
                        // Nodes met on a local network are not kept (they would be tried on every other network too).
                        let grove_nodes = explore.grove_nodes();
                        let _ = &lan;
                        if !grove_nodes.is_empty() {
                            let _ = std::fs::write(&dfile, grove_nodes.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("\n"));
                        }
                    }
                });
            }
            let g = Arc::new(gateway::Gateway {
                records: records.clone(), store: store.clone(), port: gport, dialer, force_punch, hosting: hosting.clone(),
                status: status.clone(), republish: republish.clone(), token, port80: Default::default(), port80_why: Default::default(), dec_check: Default::default(), node_port: port,
                ca, https: Default::default(), https_port, settings: settings.clone(), publish_now: publish_now.clone(),
                explore, peer_cache: Default::default(), peers: Default::default(), tor_running: Default::default(),
            });
            // Without its gateway the node is no use to this computer: a gateway that cannot start stops the node, saying why.
            tokio::spawn(async move {
                if let Err(e) = gateway::run(g).await {
                    eprintln!("The gateway could not start: {e:#}");
                    std::process::exit(1);
                }
            });
            println!("Gateway: http://localhost:{gport}/");
            // On Ctrl+C or a stop signal (the window's Stop), take the port forward off the router, then leave.
            let upnp = !no_upnp && public_addr.is_empty();
            tokio::spawn(async move {
                let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
                if upnp {
                    reach::release(port).await;
                }
                std::process::exit(0);
            });
            // Give the DHT up to 15 s to learn this computer's public IPv4 before the first look.
            for _ in 0..30 {
                if records.public_ip().is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            // Every minute: find where this computer can be reached. Publish every site's address when that changes, when the
            // owner's interval has passed (DHT records fade after about two hours), when a site is added, or on Publish now.
            let mut said = Vec::new();
            let mut last: Vec<std::net::SocketAddr> = Vec::new();
            let mut published_at = 0u64;
            let mut force = true;
            let mut was_vpn = false;
            loop {
                let vpn = settings.lock().unwrap().vpn;
                // VPN mode just turned on: take back the router's port forward at once.
                if vpn && !was_vpn && upnp {
                    reach::release(port).await;
                }
                was_vpn = vpn;
                let addrs = if public_addr.is_empty() {
                    let reach = reach::discover(port, upnp && !vpn, records.public_ip(), vpn).await;
                    if reach.notes != said {
                        for n in &reach.notes {
                            println!("  {n}");
                        }
                        said = reach.notes.clone();
                    }
                    status.reach(reach.notes, &reach.addrs);
                    reach.addrs
                } else {
                    status.reach(vec!["Addresses given by hand (--public-addr).".into()], &public_addr);
                    public_addr.clone()
                };
                let every = settings.lock().unwrap().publish_minutes.max(1) as u64 * 60;
                let due = status::now() >= published_at + every;
                let all = hosting.all_keys();
                let any_off = all.iter().any(|k| k.2);
                if (!addrs.is_empty() || any_off) && (force || due || addrs != last) {
                    let mut ok = false;
                    let listed = store.sites().unwrap_or_default();
                    let subs: std::collections::HashMap<String, std::collections::BTreeMap<String, String>> =
                        listed.iter().map(|s| (s.name.clone(), s.subs.clone())).collect();
                    let tags: std::collections::HashMap<String, Vec<store::Tag>> = listed.into_iter().map(|s| (s.name, s.tags)).collect();
                    for (name, secret, off) in all.iter().cloned() {
                        // A site turned off says so (and nothing else); a site that is on needs an address.
                        if !off && addrs.is_empty() {
                            continue;
                        }
                        // The subname list goes first (an empty one clears names the owner removed).
                        let names = records::Names { v: 1, names: subs.get(&name).cloned().unwrap_or_default() };
                        if let Err(e) = records.publish_names(secret, names).await {
                            println!("Could not publish the subnames of {name}: {e:#}");
                        }
                        if let Err(e) = records.publish_tags(secret, tags.get(&name).map(Vec::as_slice).unwrap_or(&[])).await {
                            println!("Could not publish the tags of {name}: {e:#}");
                        }
                        let record = if off {
                            records::Record { v: 1, addrs: vec![], udp: None, off: true, gone: false }
                        } else {
                            records::Record { v: 1, addrs: addrs.clone(), udp: Some(port), off: false, gone: false }
                        };
                        match records.publish(secret, record).await {
                            Ok(()) => {
                                println!("Alive: {name} {}", if off { "(turned off)".to_string() } else { format!("at {addrs:?}") });
                                ok = true;
                            }
                            Err(e) => println!("Could not publish {name}: {e:#}"),
                        }
                    }
                    // Explore: this node has sites (other nodes find it, and them, here).
                    // Only a node with a site listed in Explore says so (one with only unlisted sites stays out of it).
                    if store.sites().unwrap_or_default().iter().any(|s| !s.unlisted) {
                        records.announce_explore(port).await;
                    }
                    // Every node with an address holds a part of the search index.
                    if !addrs.is_empty() {
                        // Its place in the index changes every day (not one fixed tag across addresses).
                        let place_id: [u8; 32] = { use sha2::Digest; sha2::Sha256::new().chain_update(store.node_id()).chain_update((status::now() / 86400).to_be_bytes()).finalize().into() };
                        records.announce_index(place_id, port).await;
                    }
                    if ok || all.is_empty() {
                        published_at = status::now();
                        if ok {
                            status.published();
                        }
                        last = addrs.clone();
                    }
                    force = false;
                } else if addrs.is_empty() {
                    println!("No address to publish yet: this computer cannot be reached from the Internet.");
                }
                status.next_at(published_at + every);
                let wait = if addrs.is_empty() { 15 } else { 60 };
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
                    _ = republish.notified() => force = true,
                    _ = publish_now.notified() => force = true,
                }
            }
        }
        Command::StressNet { bootstrap, sites, conns, pids } => stress::run_net(bootstrap, sites, conns, pids).await?,
        Command::Stress { target, sites, conns, gateway, pid, site } => {
            // The API token comes from GROVE_TOKEN, never the command line (which every user of the computer can see).
            let token = std::env::var("GROVE_TOKEN").map_err(|_| anyhow::anyhow!("set GROVE_TOKEN to the node's api-token"))?;
            stress::run(target, sites, conns, gateway, token, pid, site).await?
        }
        Command::SetupHttps { .. } | Command::SetupDec { .. } => unreachable!("handled before the store"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_matches() {
        assert_eq!(super::base64(b"Man"), "TWFu");
        assert_eq!(super::base64(b"Ma"), "TWE=");
        assert_eq!(super::base64(b"M"), "TQ==");
        assert_eq!(super::base64(b"hello world"), "aGVsbG8gd29ybGQ=");
    }
}

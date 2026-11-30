//! Grove: the window of Grove's node. The node (`grove-node run`) runs in the background and keeps your sites online when
//! this window is closed; the window starts it if it is not running, shows what it does, and changes it through the node's
//! local API (127.0.0.1, with the token in the node's folder). Every action shows that it is under way until it has finished.

use serde_json::{Value, json};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

slint::include_modules!();

/// The node's folder (GROVE_HOME, else ~/.grove).
fn home() -> PathBuf {
    std::env::var_os("GROVE_HOME").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".grove"))
}

/// The gateway's port, where the API answers (GROVE_GATEWAY, else 7777).
fn gateway_port() -> u16 {
    std::env::var("GROVE_GATEWAY").ok().and_then(|p| p.parse().ok()).unwrap_or(7777)
}

/// The node program: GROVE_BIN, else `grove-node` beside this program, else the one built in this source tree, else on PATH.
fn node_bin() -> PathBuf {
    if let Some(b) = std::env::var_os("GROVE_BIN") {
        return PathBuf::from(b);
    }
    if let Ok(me) = std::env::current_exe() {
        let beside = me.with_file_name("grove-node");
        if beside.exists() {
            return beside;
        }
    }
    for kind in ["release", "debug"] {
        let built = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../node/target").join(kind).join("grove-node");
        if built.exists() {
            return built.canonicalize().unwrap_or(built);
        }
    }
    PathBuf::from("grove-node")
}

/// Reads one HTTP response (head and a Content-Length body) from a kept connection: (status, body).
fn read_response(r: &mut std::io::BufReader<std::net::TcpStream>) -> Option<(u16, String)> {
    use std::io::BufRead;
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let status: u16 = line.split(' ').nth(1)?.parse().ok()?;
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            }
        }
    }
    let mut body = vec![0u8; len.min(64 << 20)];
    r.read_exact(&mut body).ok()?;
    Some((status, String::from_utf8_lossy(&body).to_string()))
}

/// One request to the node's API; Ok(json) or Err(the node's message, or "unreachable"). On one connection, the program on
/// the port first proves it is this computer's node (only the node knows the token, so only it can answer
/// sha256(token, nonce)); only then do the token and the request go. Another program that took the port learns nothing.
fn api(method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    use sha2::{Digest, Sha256};
    let unreachable = || "unreachable".to_string();
    let token = std::fs::read_to_string(home().join("api-token")).map_err(|_| unreachable())?;
    let token = token.trim();
    let s = std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], gateway_port()).into(), Duration::from_secs(2)).map_err(|_| unreachable())?;
    // Only the long wait for changes may take long; anything else that does not answer within 15 s has failed.
    s.set_read_timeout(Some(Duration::from_secs(if path.starts_with("/_api/wait") { 90 } else { 15 }))).ok();
    let mut w = s.try_clone().map_err(|_| unreachable())?;
    let mut r = std::io::BufReader::new(s);
    let mut n = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut n)).map_err(|_| unreachable())?;
    let nonce: String = n.iter().map(|b| format!("{b:02x}")).collect();
    w.write_all(format!("GET /_api/hello HTTP/1.1\r\nHost: localhost\r\nX-Grove-Nonce: {nonce}\r\n\r\n").as_bytes()).map_err(|_| unreachable())?;
    let (status, hello) = read_response(&mut r).ok_or_else(unreachable)?;
    let want: String = Sha256::digest(format!("grove-node hello {token}{nonce}")).iter().map(|b| format!("{b:02x}")).collect();
    let proved = status == 200 && serde_json::from_str::<Value>(&hello).ok().and_then(|v| v["proof"].as_str().map(|p| p == want)).unwrap_or(false);
    if !proved {
        return Err(unreachable());
    }
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    w.write_all(format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Grove-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()).as_bytes()).map_err(|_| unreachable())?;
    let (status, rest) = read_response(&mut r).ok_or_else(unreachable)?;
    let v: Value = serde_json::from_str(&rest).unwrap_or(Value::Null);
    if status == 200 { Ok(v) } else { Err(v["error"].as_str().unwrap_or("The node refused this.").to_string()) }
}

/// Runs `work` off the window's thread, then `then` on it.
fn spawn<T: Send + 'static>(ui: &slint::Weak<AppWindow>, work: impl FnOnce() -> T + Send + 'static,
    then: impl FnOnce(&AppWindow, T) + Send + 'static) {
    let ui = ui.clone();
    std::thread::spawn(move || {
        let out = work();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = ui.upgrade() {
                then(&app, out);
            }
        });
    });
}

/* ---- the window's own settings (theme, times), in ~/.config/grove/window.json ---- */

fn window_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"));
    base.join("grove").join("window.json")
}

fn window_settings() -> Value {
    std::fs::read(window_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({}))
}

fn save_window_setting(key: &str, value: &str) {
    let mut v = window_settings();
    if !v.is_object() {
        v = json!({});
    }
    v[key] = json!(value);
    let f = window_file();
    let _ = std::fs::create_dir_all(f.parent().unwrap());
    let _ = std::fs::write(f, v.to_string());
}

/* ---- times ---- */

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn ago(secs: u64) -> String {
    match secs {
        0 => "just now".into(),
        1..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86399 => format!("{}h ago", secs / 3600),
        86400..=31_535_999 => format!("{}d ago", secs / 86400),
        _ => format!("{}y ago", secs / 31_536_000),
    }
}

fn within(secs: u64) -> String {
    match secs {
        0..=59 => "under a minute".into(),
        60..=3599 => format!("{}m", secs.div_ceil(60)),
        _ => format!("{}h", secs.div_ceil(3600)),
    }
}

/// A moment as the owner chose: "4m ago", or "5:42 PM" / "17:42" (with the day when it is not today).
fn moment(at: u64, format: &str) -> String {
    if format == "relative" {
        return ago(now().saturating_sub(at));
    }
    use chrono::{Local, TimeZone};
    let Some(t) = Local.timestamp_opt(at as i64, 0).single() else { return String::new() };
    let clock = if format == "24h" { t.format("%H:%M").to_string() } else { t.format("%-I:%M %p").to_string() };
    if t.date_naive() == Local::now().date_naive() { clock } else { format!("{}, {clock}", t.format("%b %-d %Y")) }
}

fn strings(v: &Value) -> ModelRc<SharedString> {
    let list: Vec<SharedString> = v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).map(Into::into).collect()).unwrap_or_default();
    ModelRc::new(VecModel::from(list))
}

/* ---- what is under way ---- */

/// When the current action began; a long one (start, stop, setup-dec, https, publish) shows until the node reports it done.
static WORKING_SINCE: AtomicU64 = AtomicU64::new(0);
/// A setup (pkexec) is still running: the action shows as under way, however long it takes.
static SETUP_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn begin(app: &AppWindow, what: &str) {
    WORKING_SINCE.store(now(), Ordering::Relaxed);
    app.set_working(what.into());
}

fn end(app: &AppWindow) {
    app.set_working("".into());
}

/// certutil (libnss3-tools): adds Grove's authority to each Firefox profile's own list.
fn certutil() -> Option<PathBuf> {
    ["/usr/bin/certutil", "/bin/certutil"].iter().map(PathBuf::from).find(|p| p.exists())
}

thread_local! {
    /// What each list showed last; a list is replaced only when it changed, so its rows (and an open ⓘ) stay.
    static SHOWN: std::cell::RefCell<std::collections::HashMap<&'static str, String>> = Default::default();
    /// Every row of each list; the window shows the page (10 rows) that matches its search.
    static ALL_SITES: std::cell::RefCell<Vec<SiteRow>> = Default::default();
    static ALL_ALIASES: std::cell::RefCell<Vec<AliasRow>> = Default::default();
    static ALL_EXPLORE: std::cell::RefCell<Vec<Value>> = Default::default();
    static ALL_CNAMES: std::cell::RefCell<Vec<CnameRow>> = Default::default();
    /// When the list on screen was checked (with Realtime off, the last reload): its "Checked … ago" keeps counting.
    static EXPLORE_CHECKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Pictures already read (path and file time → image).
    static IMAGES: std::cell::RefCell<std::collections::HashMap<String, (std::time::SystemTime, slint::Image)>> = Default::default();
}

const PER_PAGE: usize = 10;

/// The rows matching `query` (every word somewhere in the row's text), and the page asked for (kept within the pages there
/// are): (rows of the page, matching rows, pages, the page).
fn page_of<T: Clone>(all: &[T], text: impl Fn(&T) -> String, query: &str, page: i32) -> (Vec<T>, usize, i32, i32) {
    let words: Vec<String> = query.to_lowercase().split_whitespace().map(str::to_string).collect();
    let found: Vec<&T> = all.iter().filter(|x| { let t = text(x).to_lowercase(); words.iter().all(|w| t.contains(w)) }).collect();
    let pages = found.len().div_ceil(PER_PAGE).max(1) as i32;
    let page = page.clamp(0, pages - 1);
    let rows = found.iter().skip(page as usize * PER_PAGE).take(PER_PAGE).map(|x| (*x).clone()).collect();
    (rows, found.len(), pages, page)
}

fn image(path: &str) -> Option<slint::Image> {
    if path.is_empty() {
        return None;
    }
    let at = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    if let Some(img) = IMAGES.with(|c| c.borrow().get(path).filter(|(t, _)| *t == at).map(|(_, i)| i.clone())) {
        return Some(img);
    }
    let img = slint::Image::load_from_path(std::path::Path::new(path)).ok()?;
    if img.size().width == 0 {
        return None;
    }
    IMAGES.with(|c| {
        let mut c = c.borrow_mut();
        // At most 300 pictures are kept; then the cache starts over.
        if c.len() >= 300 {
            c.clear();
        }
        c.insert(path.to_string(), (at, img.clone()))
    });
    Some(img)
}

/// Shows the page of one list ("sites", "aliases" or "explore") that matches its search.
fn apply(app: &AppWindow, which: &str) {
    match which {
        "sites" => ALL_SITES.with(|all| {
            let all = all.borrow();
            let (rows, n, pages, page) = page_of(&all, |s| format!("{} {} {} {}", s.name, s.id, s.target,
                s.tags.iter().map(|t| t.name.to_string()).collect::<Vec<_>>().join(" ")), &app.get_sites_query(), app.get_sites_page());
            app.set_sites(ModelRc::new(VecModel::from(rows)));
            app.set_sites_total(if app.get_sites_query().is_empty() { all.len() } else { n } as i32);
            app.set_sites_pages(pages);
            app.set_sites_page(page);
        }),
        "cnames" => ALL_CNAMES.with(|all| {
            let all = all.borrow();
            let (rows, n, pages, page) = page_of(&all, |c| format!("{}.{} {} {} {}", c.sub, c.site, c.site_id, c.key, c.target), &app.get_cnames_query(), app.get_cnames_page());
            app.set_cnames(ModelRc::new(VecModel::from(rows)));
            app.set_cnames_total(n as i32);
            app.set_cnames_pages(pages);
            app.set_cnames_page(page);
        }),
        "aliases" => ALL_ALIASES.with(|all| {
            let all = all.borrow();
            let (rows, n, pages, page) = page_of(&all, |a| format!("{} {}", a.alias, a.id), &app.get_aliases_query(), app.get_aliases_page());
            app.set_aliases(ModelRc::new(VecModel::from(rows)));
            app.set_aliases_total(n as i32);
            app.set_aliases_pages(pages);
            app.set_aliases_page(page);
        }),
        _ => ALL_EXPLORE.with(|all| {
            let all = all.borrow();
            let (rows, n, pages, page) = page_of(&all, |e| format!("{} {} {} {} {}", e["title"].as_str().unwrap_or(""), e["desc"].as_str().unwrap_or(""),
                e["id"].as_str().unwrap_or(""), e["keywords"].as_str().unwrap_or(""),
                e["tags"].as_array().map(|t| t.iter().filter_map(|x| x["name"].as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default()),
                &app.get_explore_query(), app.get_explore_page());
            let rows: Vec<ExploreRow> = rows.iter().map(|e| {
                let icon = image(e["icon"].as_str().unwrap_or(""));
                let og = image(e["og"].as_str().unwrap_or(""));
                ExploreRow {
                    id: e["id"].as_str().unwrap_or("").into(),
                    title: e["title"].as_str().unwrap_or("").into(),
                    desc: e["desc"].as_str().unwrap_or("").into(),
                    active: e["active"].as_bool().unwrap_or(false),
                    own: e["own"].as_bool().unwrap_or(false),
                    has_icon: icon.is_some(),
                    icon: icon.unwrap_or_default(),
                    has_og: og.is_some(),
                    og: og.unwrap_or_default(),
                    tags: tag_rows(&e["tags"]),
                    title_cut: e["title_cut"].as_bool().unwrap_or(false),
                    desc_cut: e["desc_cut"].as_bool().unwrap_or(false),
                }
            }).collect();
            app.set_explore(ModelRc::new(VecModel::from(rows)));
            app.set_explore_total(n as i32);
            app.set_explore_pages(pages);
            app.set_explore_page(page);
        }),
    }
}

/// 999, then 1K, 1K+ (more than a round thousand), 1M, 1M+, 1B, 1B+.
fn short_count(n: u64) -> String {
    for (unit, size) in [("B", 1_000_000_000u64), ("M", 1_000_000), ("K", 1_000)] {
        if n >= size {
            return format!("{}{unit}{}", n / size, if n % size == 0 { "" } else { "+" });
        }
    }
    n.to_string()
}

/// 1234567 → 1,234,567.
fn full_count(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn hex_color(hex: &str) -> slint::Color {
    let h = hex.trim().trim_start_matches('#');
    match (h.len(), u32::from_str_radix(h, 16)) {
        (6, Ok(v)) => slint::Color::from_rgb_u8((v >> 16) as u8, (v >> 8) as u8, v as u8),
        _ => slint::Color::from_rgb_u8(0x6B, 0x72, 0x80),
    }
}

fn tag_rows(v: &Value) -> ModelRc<TagRow> {
    let rows: Vec<TagRow> = v.as_array().cloned().unwrap_or_default().iter().map(|t| {
        let hex = t["color"].as_str().unwrap_or("#6B7280");
        TagRow { name: t["name"].as_str().unwrap_or("").into(), color: hex_color(hex), hex: hex.into() }
    }).collect();
    ModelRc::new(VecModel::from(rows))
}

/// What a list row shows, without what changes on every check (so rows, and an open ⓘ, stay while nothing visible changed).
fn shown_part(sites: &Value) -> Value {
    let mut v = sites.clone();
    if let Some(a) = v.as_array_mut() {
        for e in a {
            if let Some(o) = e.as_object_mut() {
                for k in ["checked_at", "meta_at", "misses", "first_seen"] {
                    o.remove(k);
                }
            }
        }
    }
    v
}

/// "Checked 5s ago" (or the time) of the list on screen, kept current every second.
fn show_checked(app: &AppWindow) {
    let checked = EXPLORE_CHECKED.with(|c| c.get());
    let format = app.get_time_format().to_string();
    app.set_explore_checked(if checked == 0 { "".into() } else { format!("Checked {}", moment(checked, &format)).into() });
}

/// Explore's list from the node. With Realtime off it changes only on reload (`force`).
fn show_explore(app: &AppWindow, list: Result<Value, String>, force: bool) {
    let Ok(v) = list else { return };
    if !(force || app.get_explore_live() || !app.get_explore_loaded()) {
        return;
    }
    let checked = v["checked_at"].as_u64().unwrap_or(0);
    // Until the node's first round has finished, the list is still being looked for.
    if checked == 0 && v["sites"].as_array().is_none_or(|a| a.is_empty()) {
        return;
    }
    EXPLORE_CHECKED.with(|c| c.set(checked));
    show_checked(app);
    app.set_explore_loaded(true);
    if changed("explore", &shown_part(&v["sites"])) || force {
        ALL_EXPLORE.with(|a| *a.borrow_mut() = v["sites"].as_array().cloned().unwrap_or_default());
        apply(app, "explore");
    }
}

/// The system's file chooser (zenity, or kdialog on KDE): a place to save, or a file to open. GROVE_PICK (testing) answers
/// without asking. None when cancelled.
fn pick_file(save: bool, start: &std::path::Path) -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GROVE_PICK") {
        return Some(PathBuf::from(p));
    }
    if std::process::Command::new("zenity").arg("--version").output().is_err() {
        let mut k = std::process::Command::new("kdialog");
        k.arg(if save { "--getsavefilename" } else { "--getopenfilename" }).arg(start).arg("*.json");
        match k.output() {
            Ok(out) if out.status.success() => {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return (!p.is_empty()).then(|| PathBuf::from(p));
            }
            Ok(_) => return None,
            Err(_) => {}
        }
    }
    let mut cmd = std::process::Command::new("zenity");
    cmd.arg("--file-selection").arg("--title").arg(if save { "Save the Grove backup" } else { "Choose a Grove backup" });
    if save {
        cmd.arg("--save").arg("--confirm-overwrite");
    } else {
        cmd.arg("--file-filter=Grove backup | *.json");
    }
    cmd.arg(format!("--filename={}", start.display()));
    match cmd.output() {
        Ok(out) if out.status.success() => {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!p.is_empty()).then(|| PathBuf::from(p))
        }
        Ok(_) => None,
        // No file chooser at all: a backup is saved as the suggested name (said in the window); nothing is ever opened
        // that the person did not choose.
        Err(_) => save.then(|| start.to_path_buf()),
    }
}

/// Adds the tag typed in the site dialog (with its colour) to the site's tags.
fn add_tag(app: &AppWindow) {
    let name = app.get_tag_name().split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return;
    }
    let mut tags: Vec<TagRow> = app.get_site_tags().iter().collect();
    if tags.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
        app.set_tag_name("".into());
        return;
    }
    if tags.len() >= 21 {
        app.set_dialog_error("A site has at most 21 tags.".into());
        return;
    }
    let hex = app.get_tag_color().trim().to_uppercase();
    let hex = if hex.len() == 7 && hex.starts_with('#') && hex[1..].chars().all(|c| c.is_ascii_hexdigit()) { hex } else { "#6B7280".into() };
    tags.push(TagRow { name: name.chars().take(24).collect::<String>().into(), color: hex_color(&hex), hex: hex.into() });
    app.set_site_tags(ModelRc::new(VecModel::from(tags)));
    app.set_tag_name("".into());
}

fn refresh_explore(ui: &slint::Weak<AppWindow>) {
    spawn(ui, || api("GET", "/_api/explore", None), |app, r| show_explore(app, r, false));
}

fn changed(key: &'static str, value: &Value) -> bool {
    let now = value.to_string();
    SHOWN.with(|m| {
        let mut m = m.borrow_mut();
        if m.get(key) == Some(&now) { false } else { m.insert(key, now); true }
    })
}

/// Puts the node's status into the window, and ends a long action once the node shows it done.
fn show(app: &AppWindow, status: Result<Value, String>) {
    app.set_loaded(true);
    let working = app.get_working().to_string();
    let started = WORKING_SINCE.load(Ordering::Relaxed);
    let late_down = !SETUP_RUNNING.load(Ordering::Relaxed) && now() > started + 45;
    let up = status.is_ok();
    TRAY.with(|t| if let Some(t) = t.borrow().as_ref().and_then(|t| t.upgrade()) { t.set_running(up) });
    let Ok(s) = status else {
        app.set_running(false);
        if working == "stop" {
            end(app);
        }
        // A setup that restarted the node, which did not come back: the action ends, with where to look.
        if matches!(working.as_str(), "setup-dec" | "https" | "publish") && late_down {
            end(app);
            app.set_banner(format!("The node is not running. Its log is in {}.", home().join("node.log").display()).into());
        }
        if working == "start" && now() > started + 30 {
            end(app);
            app.set_banner(format!("The node did not start. Its log is in {}.", home().join("node.log").display()).into());
        }
        return;
    };
    app.set_running(true);
    show_checked(app);
    let format = app.get_time_format().to_string();
    app.set_identity(s["identity"].as_bool().unwrap_or(false));
    app.set_version(s["version"].as_str().unwrap_or("").into());
    let node = &s["node"];
    let fmt_started = moment(node["started_at"].as_u64().unwrap_or(0), &format);
    app.set_started(if format == "relative" { format!("Started {fmt_started}") } else { format!("Since {fmt_started}") }.into());
    let published = node["published_at"].as_u64().unwrap_or(0);
    app.set_published(if published == 0 { "Not yet".into() } else { moment(published, &format).into() });
    let next = node["next_publish_at"].as_u64().unwrap_or(0);
    app.set_next_publish(if next == 0 { "".into() }
        else if format == "relative" { format!("Next in {}", within(next.saturating_sub(now()))).into() }
        else { format!("Next at {}", moment(next, &format)).into() });
    app.set_publish_minutes(s["publish_minutes"].as_i64().unwrap_or(10) as i32);
    app.set_vpn(s["vpn"].as_bool().unwrap_or(false));
    app.set_relay_visits(s["relay_visits"].as_bool().unwrap_or(false));
    app.set_relay_for_others(s["relay_for_others"].as_bool().unwrap_or(true));
    app.set_relays_known(s["relays"].as_i64().unwrap_or(0) as i32);
    app.set_tor_visits(s["tor_visits"].as_bool().unwrap_or(false));
    app.set_tor_running(s["tor_running"].as_bool().unwrap_or(false));
    if changed("my_nodes", &s["my_nodes"]) { app.set_my_nodes(strings(&s["my_nodes"])); }
    app.set_dht_addr(s["dht_addr"].as_str().unwrap_or("").into());
    let peers = s["peers"].as_u64().unwrap_or(0);
    app.set_peers_short(short_count(peers).into());
    app.set_peers_full(full_count(peers).into());
    app.set_node_port(s["port"].as_i64().unwrap_or(7700) as i32);
    app.set_punches(node["punches"].as_i64().unwrap_or(0) as i32);
    if changed("notes", &node["notes"]) { app.set_notes(strings(&node["notes"])); }
    if changed("addrs", &node["addrs"]) { app.set_addrs(strings(&node["addrs"])); }
    let dec = &s["dec"];
    // On only when both endings go to this node (an older setup sent only .dec here).
    let works = dec["works"].as_bool().unwrap_or(false) && dec["names"].as_bool().unwrap_or(false);
    app.set_dec_names(dec["names"].as_bool().unwrap_or(false));
    app.set_port80(dec["port80"].as_bool().unwrap_or(false));
    app.set_dec_works(works);
    let why = dec["port80_why"].as_str().unwrap_or("");
    app.set_port80_why(why.into());
    let server = dec["server"].as_str().unwrap_or("");
    let ours = dec["port80"].as_bool().unwrap_or(false);
    app.set_port80_taken(why.starts_with("Port 80 is already used") || (!ours && !server.is_empty()));
    app.set_setup_server(if server.eq_ignore_ascii_case("apache") { "Apache".into() } else { server.into() });
    let https = &s["https"];
    let https_works = https["works"].as_bool().unwrap_or(false);
    app.set_https_works(https_works);
    let why = https["why"].as_str().unwrap_or("");
    // A rebuilt or updated node program loses its permission to use port 443; the setup gives it back.
    let why = if why.contains("may not use port 443") {
        "The node program was rebuilt or updated, which takes away its permission to use port 443. Press Set up HTTPS again to give it back (your password is asked)."
    } else { why };
    app.set_https_why(if https["trusted"].as_bool().unwrap_or(false) { why } else { "" }.into());
    app.set_https_needs_tools(false);
    app.set_gateway_port(s["gateway"].as_i64().unwrap_or(7777) as i32);
    if changed("sites", &s["sites"]) {
        let all = s["sites"].as_array().cloned().unwrap_or_default();
        // A subname's target: one of this computer's sites by name, else the key's start.
        let name_of = |key: &str| all.iter().find(|x| x["id"].as_str() == Some(key)).and_then(|x| x["name"].as_str()).map(str::to_string)
            .unwrap_or_else(|| format!("{}….d", &key[..key.len().min(10)]));
        let sites: Vec<SiteRow> = all.iter().map(|x| SiteRow {
            name: x["name"].as_str().unwrap_or("").into(),
            id: x["id"].as_str().unwrap_or("").into(),
            kind: x["kind"].as_str().unwrap_or("").into(),
            target: x["target"].as_str().unwrap_or("").into(),
            off: x["off"].as_bool().unwrap_or(false),
            tags: tag_rows(&x["tags"]),
            listed: x["listed"].as_bool().unwrap_or(true),
            subs: ModelRc::new(VecModel::from(x["subs"].as_array().cloned().unwrap_or_default().iter().map(|y| {
                let key = y["key"].as_str().unwrap_or("");
                SubRow { sub: y["sub"].as_str().unwrap_or("").into(), key: key.into(), target: name_of(key).into() }
            }).collect::<Vec<_>>())),
        }).collect();
        // Every site's CNAMEs in one list.
        let cnames: Vec<CnameRow> = all.iter().flat_map(|x| {
            let (site, site_id) = (x["name"].as_str().unwrap_or("").to_string(), x["id"].as_str().unwrap_or("").to_string());
            x["subs"].as_array().cloned().unwrap_or_default().into_iter().map(move |y| {
                let key = y["key"].as_str().unwrap_or("").to_string();
                (site.clone(), site_id.clone(), y["sub"].as_str().unwrap_or("").to_string(), key)
            })
        }).map(|(site, site_id, sub, key)| CnameRow { target: name_of(&key).into(), site: site.into(), site_id: site_id.into(), sub: sub.into(), key: key.into() }).collect();
        app.set_site_names(ModelRc::new(VecModel::from(sites.iter().map(|x| x.name.clone()).collect::<Vec<_>>())));
        ALL_SITES.with(|a| *a.borrow_mut() = sites);
        ALL_CNAMES.with(|a| *a.borrow_mut() = cnames);
        apply(app, "sites");
        apply(app, "cnames");
    }
    if changed("aliases", &s["aliases"]) {
        let aliases: Vec<AliasRow> = s["aliases"].as_array().cloned().unwrap_or_default().iter().map(|x| {
            let alias = x["alias"].as_str().unwrap_or("");
            let (name, ending) = alias.rsplit_once('.').unwrap_or((alias, ""));
            AliasRow { alias: alias.into(), name: name.into(), ending: ending.into(), id: x["id"].as_str().unwrap_or("").into() }
        }).collect();
        ALL_ALIASES.with(|a| *a.borrow_mut() = aliases);
        apply(app, "aliases");
    }

    // Long actions end when the node shows them done (counted from when the setup itself finished).
    let late = !SETUP_RUNNING.load(Ordering::Relaxed) && now() > started + 45;
    match working.as_str() {
        "start" => end(app),
        "setup-dec" if works && !SETUP_RUNNING.load(Ordering::Relaxed) => end(app),
        "setup-dec" if late => {
            end(app);
            app.set_banner("The names setup finished, but .d and .dec names do not answer yet. Check the names card for the reason.".into());
        }
        "https" if https_works && !SETUP_RUNNING.load(Ordering::Relaxed) => end(app),
        "https" if late => {
            end(app);
            app.set_banner("The HTTPS setup finished, but https://<name>.d/ does not answer yet. Check the HTTPS card for the reason.".into());
        }
        "publish" if published >= started || late => end(app),
        // The node did not stop (it refused, or did not answer): the button works again.
        "stop" if now() > started + 30 => {
            end(app);
            app.set_banner("The node did not stop. Try again, or see its log.".into());
        }
        _ => {}
    }
}

/// One status and Explore read at a time: a node that is slow to answer does not pile up threads and connections.
fn refresh(ui: &slint::Weak<AppWindow>) {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if BUSY.swap(true, Ordering::Relaxed) {
        return;
    }
    spawn(ui, || {
        // Cleared when the reads end, whatever happens to them (so the window never stops refreshing).
        struct Done;
        impl Drop for Done {
            fn drop(&mut self) { BUSY.store(false, Ordering::Relaxed); }
        }
        let _done = Done;
        (api("GET", "/_api/status", None), api("GET", "/_api/explore", None))
    }, |app, (status, explore)| {
        show(app, status);
        show_explore(app, explore, false);
    });
}

/// Starts `grove-node run` in the background, in its own process group, so it outlives this window. Extra arguments for testing
/// come from GROVE_ARGS.
fn start_node() -> Result<(), String> {
    let mut args: Vec<String> = vec!["--home".into(), home().display().to_string(), "run".into()];
    if let Ok(extra) = std::env::var("GROVE_ARGS") {
        args.extend(extra.split_whitespace().map(str::to_string));
    }
    std::fs::create_dir_all(home()).map_err(|e| e.to_string())?;
    let log = std::fs::File::create(home().join("node.log")).map_err(|e| e.to_string())?;
    use std::os::unix::process::CommandExt;
    std::process::Command::new(node_bin())
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log)
        .process_group(0)
        .spawn()
        // Reaped when it ends, so a stopped node leaves nothing behind.
        .map(|mut child| { std::thread::spawn(move || { let _ = child.wait(); }); })
        .map_err(|e| format!("The node could not start ({}): {e}", node_bin().display()))
}

/// Stops the node and starts it again (after a setup that changed what it may use).
fn restart_node() -> Result<(), String> {
    let _ = api("POST", "/_api/stop", Some(json!({})));
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        if api("GET", "/_api/status", None).is_err() {
            break;
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    start_node()
}

/// Opens an address in the user's browser (BROWSER if set, else xdg-open).
/// Opens an address in the browser: each program named in BROWSER (separated by ':'), else xdg-open. The program is waited
/// for in the background, so none is left behind.
fn open_url(url: &str) {
    let mut openers: Vec<String> = std::env::var("BROWSER").unwrap_or_default().split(':').map(str::trim)
        .filter(|s| !s.is_empty()).map(str::to_string).collect();
    openers.push("xdg-open".into());
    for o in openers {
        let mut parts = o.split_whitespace();
        let Some(program) = parts.next() else { continue };
        if let Ok(mut child) = std::process::Command::new(program).args(parts).arg(url).spawn() {
            std::thread::spawn(move || { let _ = child.wait(); });
            return;
        }
    }
}

fn words(phrase: &str) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(phrase.split_whitespace().map(SharedString::from).collect::<Vec<_>>()))
}

/// Runs a node command as root through pkexec (the system asks for the password); its last error line when it fails.
fn as_root(args: &[String]) -> Result<(), String> {
    let out = std::process::Command::new("pkexec").args(args).output().map_err(|e| format!("pkexec could not run: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
    Err(match err.lines().rev().find(|l| l.starts_with("Error:")) {
        Some(w) => format!("The setup did not finish: {}.", w.trim_start_matches("Error:").trim()),
        None if out.status.code() == Some(126) || out.status.code() == Some(127) => "The setup did not finish: the password was not given.".into(),
        None if !last.is_empty() => format!("The setup did not finish: {last}"),
        None => "The setup did not finish.".into(),
    })
}

fn bin() -> String {
    node_bin().canonicalize().unwrap_or_else(|_| node_bin()).display().to_string()
}

/// `setup-dec`: the node takes port 80 itself (then restarts), or `forward` adds a rule to the web server already there.
fn setup_dec(forward: Option<String>) -> Result<(), String> {
    let b = bin();
    let mut args = vec![b, "setup-dec".into()];
    if let Some(f) = &forward {
        args.extend(["--forward".into(), f.clone(), "--gateway-port".into(), gateway_port().to_string()]);
    }
    as_root(&args)?;
    if forward.is_none() { restart_node() } else { Ok(()) }
}

/// `setup-https`: trust the node's .dec-only authority in this computer's list and in Brave's, Chrome's and Chromium's
/// policies, and let the node use port 443 (as root, once); then restart the node so it takes port 443.
fn setup_https() -> Result<(), String> {
    // The authority is always the node's own file in its folder; never a path anyone else could name.
    api("GET", "/_api/status", None)?;
    let ca = home().join("grove-ca.pem").display().to_string();
    let ca_key = home().join("grove-ca.key").display().to_string();
    let b = bin();
    as_root(&[b, "setup-https".into(), "--ca".into(), ca_key])?;
    // Firefox keeps a list per profile; with certutil (if present) the authority goes there too.
    if let Some(certutil) = certutil() {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        for base in [home.join(".mozilla/firefox"), home.join("snap/firefox/common/.mozilla/firefox")] {
            if let Ok(rd) = std::fs::read_dir(&base) {
                for p in rd.flatten().map(|e| e.path()).filter(|p| p.join("cert9.db").exists()) {
                    let d = format!("sql:{}", p.display());
                    // The older authority goes; the current one comes in.
                    let _ = std::process::Command::new(&certutil).args(["-d", &d, "-D", "-n", "Grove .dec names"]).output();
                    let _ = std::process::Command::new(&certutil).args(["-d", &d, "-A", "-t", "C,,", "-n", "Grove .dec names", "-i", &ca]).output();
                }
            }
        }
    }
    restart_node()
}

fn main() -> Result<(), slint::PlatformError> {
    // One window per user: opening Grove again (from the app menu) shows the one already running, from the tray too.
    let Some(listener) = single_instance() else { return Ok(()) };
    let app = AppWindow::new()?;
    let ui = app.as_weak();

    // The window's own settings.
    let ws = window_settings();
    if let Some(t) = ws["theme"].as_str() {
        app.global::<Theme>().set_choice(t.into());
    }
    if let Some(t) = ws["time"].as_str() {
        app.set_time_format(t.into());
    }
    let live = ws["explore_live"].as_str() != Some("off");
    app.set_explore_live(live);

    // Starts the node when it is not running yet, then keeps the window in step every 2 seconds.
    spawn(&ui, || api("GET", "/_api/status", None), |app, status| {
        if status.is_err() {
            begin(app, "start");
            if let Err(e) = start_node() {
                end(app);
                app.set_banner(e.into());
            }
        }
        show(app, status);
    });
    // Everything updates at once: the node answers /_api/wait as soon as anything changes, and the window asks again.
    {
        let ui = ui.clone();
        std::thread::spawn(move || {
            let mut v = u64::MAX;
            let mut told_live = false;
            loop {
                match api("GET", &format!("/_api/wait?v={v}"), None) {
                    Ok(r) => {
                        v = r["v"].as_u64().unwrap_or(0);
                        // A node that (re)started learns the Realtime choice, once (it does not wake Explore again on every change).
                        if !told_live {
                            let live = window_settings()["explore_live"].as_str() != Some("off");
                            let _ = api("POST", "/_api/explore/live", Some(json!({"on": live})));
                            told_live = true;
                        }
                        let ui = ui.clone();
                        let _ = slint::invoke_from_event_loop(move || refresh(&ui));
                    }
                    Err(_) => {
                        v = u64::MAX;
                        told_live = false;
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
    }
    // Times written as "4m ago" move on, and a stopped node shows at once.
    let timer = slint::Timer::default();
    {
        let ui = ui.clone();
        timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || refresh(&ui));
    }

    app.on_start_node({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            begin(&app, "start");
            if let Err(e) = start_node() {
                end(&app);
                app.set_banner(e.into());
            }
        }
    });
    app.on_stop_node({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "stop"); }
            spawn(&ui, || api("POST", "/_api/stop", Some(json!({}))), |app, r| {
                if let Err(e) = r {
                    if e != "unreachable" {
                        end(app);
                        app.set_banner(e.into());
                    }
                }
            });
        }
    });
    app.on_create_identity({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "identity"); }
            spawn(&ui, || api("POST", "/_api/identity", Some(json!({}))), |app, r| {
                end(app);
                match r {
                    Ok(v) => {
                        app.set_words(words(v["phrase"].as_str().unwrap_or("")));
                        app.set_onboarding("created".into());
                    }
                    Err(e) => app.set_banner(e.into()),
                }
            });
        }
    });
    app.on_restore_identity({
        let ui = ui.clone();
        move |phrase| {
            if let Some(app) = ui.upgrade() { begin(&app, "restore"); app.set_dialog_error("".into()); }
            let phrase = phrase.to_string();
            spawn(&ui, move || api("POST", "/_api/identity", Some(json!({"phrase": phrase}))), |app, r| {
                end(app);
                match r {
                    Ok(_) => {
                        app.set_restore_text("".into());
                        app.set_onboarding("choose".into());
                        refresh(&app.as_weak());
                        // The words are back; the backup file brings back the sites.
                        app.set_page("identity".into());
                        app.set_notice("Your words are restored. Now restore your backup file to bring back your sites.".into());
                    }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_sign_out({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            app.set_dialog_error("".into());
            begin(&app, "sign-out");
            spawn(&ui, || api("POST", "/_api/identity/forget", Some(json!({"confirm": "sign out"}))), |app, r| {
                end(app);
                match r {
                    Ok(_) => {
                        app.set_dialog("".into());
                        app.set_page("overview".into());
                        app.set_identity(false);
                        refresh(&app.as_weak());
                    }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_show_phrase({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "phrase"); }
            spawn(&ui, || api("GET", "/_api/identity", None), |app, r| {
                end(app);
                match r {
                    Ok(v) => { app.set_words(words(v["phrase"].as_str().unwrap_or(""))); app.set_dialog("phrase".into()); }
                    Err(e) => app.set_banner(e.into()),
                }
            });
        }
    });
    app.on_add_site({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            let (name, kind, target) = (app.get_site_name().to_string(), app.get_site_kind().to_string(), app.get_site_target().to_string());
            let old = app.get_site_edit().to_string();
            begin(&app, "add-site");
            app.set_dialog_error("".into());
            let mut body = if kind == "folder" { json!({"name": name, "dir": target}) } else { json!({"name": name, "backend": target}) };
            // A tag typed but not added yet goes along too.
            add_tag(&app);
            body["listed"] = json!(app.get_site_listed());
            body["tags"] = json!(app.get_site_tags().iter().map(|t| json!({"name": t.name.to_string(), "color": t.hex.to_string()})).collect::<Vec<_>>());
            let path = if old.is_empty() { "/_api/sites" } else { body["old"] = json!(old); "/_api/sites/edit" };
            spawn(&ui, move || api("POST", path, Some(body)), |app, r| {
                end(app);
                match r {
                    Ok(_) => { app.set_dialog("".into()); refresh(&app.as_weak()); }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_remove_site({
        let ui = ui.clone();
        move |name| {
            if let Some(app) = ui.upgrade() { begin(&app, "remove-site"); }
            let name = name.to_string();
            spawn(&ui, move || api("POST", "/_api/sites/remove", Some(json!({"name": name}))), |app, r| {
                end(app);
                match r {
                    Ok(_) => { app.set_dialog("".into()); refresh(&app.as_weak()); }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_add_alias({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            let mut body = json!({"alias": app.get_alias_name().to_string(), "key": app.get_alias_key().to_string()});
            let old = app.get_alias_edit().to_string();
            let path = if old.is_empty() { "/_api/aliases" } else { body["old"] = json!(old); "/_api/aliases/edit" };
            begin(&app, "add-alias");
            app.set_dialog_error("".into());
            spawn(&ui, move || api("POST", path, Some(body)), |app, r| {
                end(app);
                match r {
                    Ok(_) => { app.set_dialog("".into()); refresh(&app.as_weak()); }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_remove_alias({
        let ui = ui.clone();
        move |alias| {
            if let Some(app) = ui.upgrade() { app.set_dialog_error("".into()); begin(&app, "remove-alias"); }
            let alias = alias.to_string();
            spawn(&ui, move || api("POST", "/_api/aliases/remove", Some(json!({"alias": alias}))), |app, r| {
                end(app);
                match r {
                    Ok(_) => { app.set_dialog("".into()); refresh(&app.as_weak()); }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    app.on_add_subname({
        let ui = ui.clone();
        move |site| {
            let Some(app) = ui.upgrade() else { return };
            let was = app.get_sub_was().to_string();
            let (was_sub, was_site) = was.split_once('.').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or_default();
            let body = json!({"site": site.to_string(), "sub": app.get_sub_name().to_string(), "target": app.get_sub_target().to_string(),
                "was_site": was_site, "was_sub": was_sub});
            begin(&app, "add-sub");
            app.set_dialog_error("".into());
            spawn(&ui, move || api("POST", "/_api/subnames", Some(body)), |app, r| {
                end(app);
                match r {
                    Ok(_) => { app.set_sub_name("".into()); app.set_sub_target("".into()); app.set_sub_was("".into()); app.set_dialog("".into()); refresh(&app.as_weak()); }
                    Err(e) => app.set_dialog_error(e.into()),
                }
            });
        }
    });
    // Edit a CNAME: the same dialog, filled in. It points to one of your sites by its name, else to the key.
    app.on_edit_cname({
        let ui = ui.clone();
        move |site, sub, key, target| {
            let Some(app) = ui.upgrade() else { return };
            let own = app.get_site_names().iter().any(|n| n == target);
            app.set_sub_site(site.clone());
            app.set_sub_name(sub.clone());
            app.set_sub_target(if own { target } else { key });
            app.set_sub_was(format!("{sub}.{site}").into());
            app.set_dialog_error("".into());
            app.set_dialog("cname".into());
        }
    });
    app.on_remove_subname({
        let ui = ui.clone();
        move |site, sub| {
            if let Some(app) = ui.upgrade() { begin(&app, &format!("rm-sub:{sub}.{site}")); }
            let body = json!({"site": site.to_string(), "sub": sub.to_string()});
            spawn(&ui, move || api("POST", "/_api/subnames/remove", Some(body)), |app, r| {
                end(app);
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_open_site({
        let ui = ui.clone();
        move |label| {
            if let Some(app) = ui.upgrade() {
                open_url(&app.invoke_link(label).to_string());
            }
        }
    });
    // .dec names: when another web server already has port 80, the window asks first whether to forward through it. The
    // action shows as under way until http://<name>.dec/ really answers.
    app.on_setup_dec({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            if app.get_port80_taken() {
                app.set_dialog_error("".into());
                app.set_dialog("setup".into());
                return;
            }
            begin(&app, "setup-dec");
            SETUP_RUNNING.store(true, Ordering::Relaxed);
            spawn(&ui, || setup_dec(None), |app, r| {
                SETUP_RUNNING.store(false, Ordering::Relaxed);
                WORKING_SINCE.store(now(), Ordering::Relaxed);
                if let Err(e) = r {
                    end(app);
                    app.set_banner(e.into());
                }
            });
        }
    });
    app.on_setup_forward({
        let ui = ui.clone();
        move |server| {
            let Some(app) = ui.upgrade() else { return };
            begin(&app, "setup-dec");
            app.set_dialog_error("".into());
            let server = server.to_string();
            SETUP_RUNNING.store(true, Ordering::Relaxed);
            spawn(&ui, move || setup_dec(Some(server)), |app, r| {
                SETUP_RUNNING.store(false, Ordering::Relaxed);
                WORKING_SINCE.store(now(), Ordering::Relaxed);
                match r {
                    Ok(()) => app.set_dialog("".into()),
                    Err(e) => { end(app); app.set_dialog_error(e.clone().into()); app.set_banner(e.into()); }
                }
            });
        }
    });
    app.on_setup_https({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            begin(&app, "https");
            app.set_dialog_error("".into());
            SETUP_RUNNING.store(true, Ordering::Relaxed);
            spawn(&ui, setup_https, |app, r| {
                SETUP_RUNNING.store(false, Ordering::Relaxed);
                WORKING_SINCE.store(now(), Ordering::Relaxed);
                match r {
                    Ok(()) => app.set_dialog("".into()),
                    Err(e) => { end(app); app.set_dialog_error(e.clone().into()); app.set_banner(e.into()); }
                }
            });
        }
    });
    app.on_publish_now({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "publish"); }
            spawn(&ui, || api("POST", "/_api/publish", Some(json!({}))), |app, r| {
                if let Err(e) = r { end(app); app.set_banner(e.into()); }
            });
        }
    });
    // Check again: the node looks for its addresses at once (and publishes if it finds them).
    app.on_check_again({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "check"); }
            spawn(&ui, || { let r = api("POST", "/_api/publish", Some(json!({}))); std::thread::sleep(Duration::from_secs(6)); r }, |app, r| {
                end(app);
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_set_publish({
        let ui = ui.clone();
        move |minutes| {
            if let Some(app) = ui.upgrade() { app.set_publish_minutes(minutes); }
            spawn(&ui, move || api("POST", "/_api/settings", Some(json!({"publish_minutes": minutes}))), |app, r| {
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_power_site({
        let ui = ui.clone();
        move |name, on| {
            if let Some(app) = ui.upgrade() { begin(&app, &format!("power:{name}")); }
            let name = name.to_string();
            spawn(&ui, move || api("POST", "/_api/sites/power", Some(json!({"name": name, "on": on}))), |app, r| {
                end(app);
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    // Explore's search: what this node knows shows at once; half a second after typing stops, the whole network is asked too.
    let search_timer = std::rc::Rc::new(slint::Timer::default());
    app.on_filter({
        let ui = ui.clone();
        let search_timer = search_timer.clone();
        move |which| {
            let Some(app) = ui.upgrade() else { return };
            apply(&app, &which);
            if which == "explore" {
                let ui = ui.clone();
                search_timer.start(slint::TimerMode::SingleShot, Duration::from_millis(500), move || {
                    let Some(app) = ui.upgrade() else { return };
                    let q = app.get_explore_query().trim().to_string();
                    if q.chars().count() < 2 {
                        return;
                    }
                    app.set_explore_searching(true);
                    spawn(&ui, move || { let r = api("POST", "/_api/search", Some(json!({"q": q}))); r.and_then(|_| api("GET", "/_api/explore", None)) }, |app, r| {
                        app.set_explore_searching(false);
                        if let Ok(v) = r { show_explore(app, Ok(v), true); }
                    });
                });
            }
        }
    });
    app.on_upnp_note(|n| n.starts_with("UPnP:"));
    app.on_save_backup({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "backup"); app.set_notice("".into()); }
            spawn(&ui, || -> Result<String, String> {
                let b = api("GET", "/_api/backup", None)?;
                let day = chrono::Local::now().format("%Y-%m-%d");
                let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
                let suggested = home.join(format!("grove-backup-{day}.json"));
                let path = match pick_file(true, &suggested) {
                    Some(p) => p,
                    None => return Err(String::new()),
                };
                std::fs::write(&path, serde_json::to_vec_pretty(&b).unwrap_or_default()).map_err(|e| format!("The backup could not be saved: {e}"))?;
                Ok(path.display().to_string())
            }, |app, r| {
                end(app);
                match r {
                    Ok(p) => app.set_notice(format!("Backup saved: {p}").into()),
                    Err(e) if e.is_empty() => {}
                    Err(e) => app.set_banner(e.into()),
                }
            });
        }
    });
    app.on_restore_backup({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "restore-backup"); app.set_notice("".into()); }
            spawn(&ui, || -> Result<Value, String> {
                let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
                let Some(path) = pick_file(false, &home) else { return Err(String::new()) };
                let raw = std::fs::read(&path).map_err(|e| format!("The file could not be read: {e}"))?;
                let b: Value = serde_json::from_slice(&raw).map_err(|_| "This is not a Grove backup file.".to_string())?;
                api("POST", "/_api/backup/restore", Some(json!({"backup": b})))
            }, |app, r| {
                end(app);
                match r {
                    Ok(v) => app.set_notice(format!("Restored {} sites and {} aliases. Sites whose folder is not on this computer wait for one (Edit in Sites).",
                        v["sites"].as_u64().unwrap_or(0), v["aliases"].as_u64().unwrap_or(0)).into()),
                    Err(e) if e.is_empty() => {}
                    Err(e) => app.set_banner(e.into()),
                }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_sub_site_id({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return "".into() };
            let name = app.get_sub_site();
            ALL_SITES.with(|a| a.borrow().iter().find(|s| s.name == name).map(|s| s.id.clone()).unwrap_or_default())
        }
    });
    app.on_hex_color(|h| hex_color(&h));
    app.on_add_tag({
        let ui = ui.clone();
        move || { if let Some(app) = ui.upgrade() { add_tag(&app); } }
    });
    app.on_remove_tag({
        let ui = ui.clone();
        move |i| {
            let Some(app) = ui.upgrade() else { return };
            let mut tags: Vec<TagRow> = app.get_site_tags().iter().collect();
            if (i as usize) < tags.len() { tags.remove(i as usize); }
            app.set_site_tags(ModelRc::new(VecModel::from(tags)));
        }
    });
    // Add a node: saved, then the node restarts to start from it (the DHT takes its first nodes only when it starts).
    app.on_add_node({
        let ui = ui.clone();
        move || {
            let Some(app) = ui.upgrade() else { return };
            let node = app.get_node_text().trim().to_string();
            if node.is_empty() {
                return;
            }
            begin(&app, "node");
            spawn(&ui, move || api("POST", "/_api/nodes", Some(json!({"node": node}))).and_then(|_| restart_node()), |app, r| {
                end(app);
                match r {
                    Ok(()) => app.set_node_text("".into()),
                    Err(e) => app.set_banner(e.into()),
                }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_remove_node({
        let ui = ui.clone();
        move |node| {
            if let Some(app) = ui.upgrade() { begin(&app, &format!("node:{node}")); }
            let node = node.to_string();
            spawn(&ui, move || api("POST", "/_api/nodes", Some(json!({"remove": node}))).map(|_| ()), |app, r| {
                end(app);
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_set_relay({
        let ui = ui.clone();
        move |which, on| {
            let which = which.to_string();
            spawn(&ui, move || api("POST", "/_api/settings", Some(json!({ which: on }))), |app, r| {
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_set_vpn({
        let ui = ui.clone();
        move |on| {
            spawn(&ui, move || api("POST", "/_api/settings", Some(json!({"vpn": on}))), |app, r| {
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh(&app.as_weak());
            });
        }
    });
    app.on_set_explore_live({
        let ui = ui.clone();
        move |on| {
            save_window_setting("explore_live", if on { "on" } else { "off" });
            spawn(&ui, move || api("POST", "/_api/explore/live", Some(json!({"on": on}))), |app, r| {
                if let Err(e) = r { app.set_banner(e.into()); }
                refresh_explore(&app.as_weak());
            });
        }
    });
    app.on_reload_explore({
        let ui = ui.clone();
        move || {
            if let Some(app) = ui.upgrade() { begin(&app, "explore"); }
            spawn(&ui, || { let r = api("POST", "/_api/explore/refresh", Some(json!({}))); r.and_then(|_| api("GET", "/_api/explore", None)) }, |app, r| {
                end(app);
                match r {
                    Ok(v) => show_explore(app, Ok(v), true),
                    Err(e) => app.set_banner(e.into()),
                }
            });
        }
    });
    app.on_set_time_format({
        let ui = ui.clone();
        move |f| {
            save_window_setting("time", &f);
            if let Some(app) = ui.upgrade() { app.set_time_format(f); }
            refresh(&ui);
        }
    });
    app.on_set_theme(|t| save_window_setting("theme", &t));

    if let Some(listener) = listener {
        let ui = ui.clone();
        std::thread::spawn(move || {
            for c in listener.incoming().flatten() {
                drop(c);
                let ui = ui.clone();
                let _ = slint::invoke_from_event_loop(move || { if let Some(app) = ui.upgrade() { let _ = app.show(); } });
            }
        });
    }
    // The tray icon, where the desktop has a tray (most do; GNOME with the AppIndicator extension): closing the window then
    // only hides it, like other apps that keep running. Without a tray, closing the window quits it, as before (the node keeps
    // running either way).
    let tray = if has_tray() { GroveTray::new().ok() } else { None };
    if let Some(tray) = &tray {
        tray.on_open_window({ let ui = ui.clone(); move || { if let Some(app) = ui.upgrade() { let _ = app.show(); } } });
        tray.on_toggle_node({
            let ui = ui.clone();
            move || {
                if let Some(app) = ui.upgrade() {
                    // Not while something else is under way (a setup, a start, a stop).
                    if !app.get_working().is_empty() {
                        let _ = app.show();
                        return;
                    }
                    if app.get_running() { app.invoke_stop_node() } else { app.invoke_start_node() }
                }
            }
        });
        tray.on_quit_window(|| { let _ = slint::quit_event_loop(); });
        tray.on_stop_and_quit(|| {
            std::thread::spawn(|| {
                let _ = api("POST", "/_api/stop", Some(json!({})));
                let _ = slint::invoke_from_event_loop(|| { let _ = slint::quit_event_loop(); });
            });
        });
        app.window().on_close_requested(|| slint::CloseRequestResponse::HideWindow);
        TRAY.with(|t| *t.borrow_mut() = Some(tray.as_weak()));
    }
    app.show()?;
    if tray.is_some() {
        slint::run_event_loop_until_quit()
    } else {
        slint::run_event_loop()
    }
}

thread_local! {
    static TRAY: std::cell::RefCell<Option<slint::Weak<GroveTray>>> = Default::default();
}

/// Whether the desktop shows tray icons (a StatusNotifierWatcher on the session bus).
fn has_tray() -> bool {
    std::process::Command::new("busctl").args(["--user", "--no-pager", "--no-legend", "list"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("org.kde.StatusNotifierWatcher")).unwrap_or(false)
}

/// The first window holds a socket in this user's own runtime folder (only they can reach it); a second start tells it to
/// show itself and quits. A socket left by a window that crashed is replaced.
/// None: another window is open (it was told to show itself). Some(listener or nothing): this window opens.
fn single_instance() -> Option<Option<std::os::unix::net::UnixListener>> {
    let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir()) else {
        // No runtime folder: one window cannot be ensured, so this one just opens.
        return Some(None);
    };
    let home = home().display().to_string();
    let path = dir.join(format!("grove-window-{:x}", home.bytes().fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64))));
    if std::os::unix::net::UnixStream::connect(&path).is_ok() {
        return None;
    }
    let _ = std::fs::remove_file(&path);
    Some(std::os::unix::net::UnixListener::bind(&path).ok())
}

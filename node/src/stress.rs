//! Testing only (hidden `grove-node stress`): a load test of one node from many fake sites, on a private network. It signs a
//! search posting for each of N made-up sites and sends them all to the node, gossips their keys to it, and meanwhile
//! measures how fast the node still answers searches, its own API and a real site, and how much memory it uses.

use crate::explore::{Posting, Query, words_of};
use http_body_util::BodyExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const VOCAB: usize = 5000;

fn word(i: u64) -> String {
    format!("w{}", i % VOCAB as u64)
}

fn secret(i: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("grove-node stress site {i}")).into()
}

fn posting(i: u64, now: u64) -> Posting {
    let s = secret(i);
    let site = crate::keys::encode_id(&crate::keys::public_key(&s));
    let words: Vec<String> = (0..8).map(|k| word(i.wrapping_mul(2654435761).wrapping_add(k * 7919))).collect();
    let text = words.join(" ");
    Posting { site, title: format!("Bot site {i}"), desc: format!("A test site about {text}"), tags: vec![],
        words: words_of(&[&format!("bot site {i}"), &text]), at: now, nonce: 0, nonce2: 0, sig: String::new() }.sign(&s)
}

async fn post(sender: &mut hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>, path: &str, body: Vec<u8>)
    -> Option<(Duration, Vec<u8>)> {
    let t = Instant::now();
    sender.ready().await.ok()?;
    let req = hyper::Request::post(path).header("host", "explore.dec").header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(body))).ok()?;
    let res = sender.send_request(req).await.ok()?;
    let b = res.into_body().collect().await.ok()?.to_bytes().to_vec();
    Some((t.elapsed(), b))
}

fn rss_mb(pid: u32) -> f64 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok()))
        .map(|kb| kb / 1024.0).unwrap_or(0.0)
}

fn pctl(v: &mut [Duration], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort();
    v[((v.len() - 1) as f64 * p) as usize].as_secs_f64() * 1000.0
}

/// One probe of the node while it is loaded: a search, its API status, and a real site through its gateway (ms).
async fn probe(target: std::net::SocketAddr, gateway: u16, token: &str, site: &str) -> (f64, f64, f64) {
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let search = match crate::explore::connect(target).await {
        Some(mut s) => post(&mut s, "/_grove/search", serde_json::to_vec(&Query { q: vec![word(42)] }).unwrap()).await.map(|_| ms(t)).unwrap_or(-1.0),
        None => -1.0,
    };
    let get = async |host: &str, path: &str, auth: bool| -> f64 {
        let t = Instant::now();
        let Ok(tcp) = tokio::net::TcpStream::connect(("127.0.0.1", gateway)).await else { return -1.0 };
        let Ok((mut s, c)) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await else { return -1.0 };
        tokio::spawn(c);
        let mut r = hyper::Request::get(path).header("host", host);
        if auth {
            r = r.header("x-grove-token", token);
        }
        let Ok(req) = r.body(http_body_util::Empty::<bytes::Bytes>::new()) else { return -1.0 };
        match tokio::time::timeout(Duration::from_secs(30), s.send_request(req)).await {
            Ok(Ok(res)) if res.status().is_success() => { let _ = res.into_body().collect().await; ms(t) }
            _ => -1.0,
        }
    };
    let api = get("localhost", "/_api/status", true).await;
    let visit = get(&format!("{site}.d"), "/", false).await;
    (search, api, visit)
}

pub async fn run(target: std::net::SocketAddr, sites: u64, conns: usize, gateway: u16, token: String, pid: u32, site: String) -> anyhow::Result<()> {
    let now = crate::status::now();
    println!("Load test: {sites} made-up sites against {target} ({conns} connections). Node memory at start: {:.0} MB", rss_mb(pid));
    let (s, a, v) = probe(target, gateway, &token, &site).await;
    println!("  before: search {s:.1} ms, API {a:.1} ms, real site {v:.1} ms");

    // 1. Postings, signed on every core, sent over `conns` kept connections.
    let next = Arc::new(AtomicU64::new(0));
    let (sent, failed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let lat = Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
    let started = Instant::now();
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..conns {
        let (next, sent, failed, lat) = (next.clone(), sent.clone(), failed.clone(), lat.clone());
        workers.spawn(async move {
            let mut sender = crate::explore::connect(target).await;
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= sites {
                    break;
                }
                let body = tokio::task::spawn_blocking(move || serde_json::to_vec(&posting(i, now)).unwrap()).await.unwrap();
                let ok = match sender.as_mut() {
                    Some(s) => post(s, "/_grove/index", body).await,
                    None => None,
                };
                match ok {
                    Some((d, _)) => {
                        sent.fetch_add(1, Ordering::Relaxed);
                        if i % 97 == 0 {
                            lat.lock().unwrap().push(d);
                        }
                    }
                    None => {
                        failed.fetch_add(1, Ordering::Relaxed);
                        sender = crate::explore::connect(target).await;
                    }
                }
            }
        });
    }
    // Meanwhile, every 10 s: progress, memory, and how the node answers.
    let mut probes = Vec::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            r = workers.join_next() => { if r.is_none() { break; } else { continue; } }
        }
        let done = sent.load(Ordering::Relaxed);
        let rate = done as f64 / started.elapsed().as_secs_f64();
        let (s, a, v) = probe(target, gateway, &token, &site).await;
        probes.push((s, a, v));
        println!("  {:>4.0}s: {done} sent ({rate:.0}/s), {} failed, memory {:.0} MB | search {s:.1} ms, API {a:.1} ms, real site {v:.1} ms",
            started.elapsed().as_secs_f64(), failed.load(Ordering::Relaxed), rss_mb(pid));
        if started.elapsed() > Duration::from_secs(4 * 3600) {
            println!("  stopped after 4 hours");
            workers.abort_all();
            break;
        }
    }
    let mut l = lat.lock().unwrap().clone();
    println!("Postings: {} sent, {} failed in {:.0} s ({:.0}/s); each took p50 {:.1} ms, p99 {:.1} ms",
        sent.load(Ordering::Relaxed), failed.load(Ordering::Relaxed), started.elapsed().as_secs_f64(),
        sent.load(Ordering::Relaxed) as f64 / started.elapsed().as_secs_f64(), pctl(&mut l, 0.5), pctl(&mut l, 0.99));

    // 2. Gossip: the same keys offered as "sites I know", 1,000 per message.
    let t = Instant::now();
    let mut g = crate::explore::connect(target).await;
    let mut offered = 0u64;
    for chunk in 0..(sites.min(200_000) / 1000) {
        let ids: Vec<String> = (chunk * 1000..(chunk + 1) * 1000).map(|i| crate::keys::encode_id(&crate::keys::public_key(&secret(i)))).collect();
        let body = serde_json::to_vec(&crate::explore::Exchange { sites: vec![], known: ids, dht: None, net: crate::net::name() }).unwrap();
        if let Some(s) = g.as_mut() {
            if post(s, "/_grove/explore", body).await.is_some() {
                offered += 1000;
            } else {
                g = crate::explore::connect(target).await;
            }
        }
    }
    println!("Gossip: {offered} keys offered in {:.1} s", t.elapsed().as_secs_f64());

    // 3. Searches after the load: 200 one-word and two-word searches.
    let mut times = Vec::new();
    let mut hits = 0;
    if let Some(mut s) = crate::explore::connect(target).await {
        for k in 0..200u64 {
            let q = if k % 2 == 0 { vec![word(k * 13)] } else { vec![word(k * 13), word(k * 13 + 7919)] };
            if let Some((d, b)) = post(&mut s, "/_grove/search", serde_json::to_vec(&Query { q }).unwrap()).await {
                times.push(d);
                hits += serde_json::from_slice::<Vec<Posting>>(&b).map(|v| v.len()).unwrap_or(0);
            }
        }
    }
    println!("Search after load: 200 searches, p50 {:.2} ms, p99 {:.2} ms, {hits} results in all", pctl(&mut times.clone(), 0.5), pctl(&mut times, 0.99));
    for wait in [5, 30, 60] {
        tokio::time::sleep(Duration::from_secs(if wait == 5 { 5 } else { wait - 5 })).await;
        let (s, a, v) = probe(target, gateway, &token, &site).await;
        println!("  {wait}s after: search {s:.1} ms, API {a:.1} ms, real site {v:.1} ms, memory {:.0} MB", rss_mb(pid));
    }
    Ok(())
}


/// The network test: N nodes (each its own address), made-up sites posted to the holders of their words (as owners do), then
/// searches asked of the holders (as nodes do): throughput, where postings landed, search time and whether results come back.
pub async fn run_net(bootstrap: Vec<String>, sites: u64, conns: usize, pids: std::path::PathBuf) -> anyhow::Result<()> {
    crate::reach::ALLOW_LOCAL.store(true, Ordering::Relaxed);
    let records = Arc::new(crate::records::Records::start_at(&bootstrap, &[], Some([127, 0, 0, 250].into()), 0)?);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let top = crate::records::place(0, &[0u8; 32]);
    let nodes = records.index_peers(top).await;
    let pids: Vec<u32> = std::fs::read_to_string(&pids)?.split_whitespace().filter_map(|p| p.parse().ok()).collect();
    let mem = || pids.iter().map(|p| rss_mb(*p)).sum::<f64>();
    println!("Network test: {} nodes found holding the index; {sites} made-up sites; {conns} senders. Nodes' memory: {:.0} MB in all", nodes.len(), mem());
    let nodes = Arc::new(nodes);
    let now = crate::status::now();
    let (next, sent, deliveries, failed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let started = Instant::now();
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..conns {
        let (next, sent, deliveries, failed, nodes) = (next.clone(), sent.clone(), deliveries.clone(), failed.clone(), nodes.clone());
        workers.spawn(async move {
            let mut pool: std::collections::HashMap<std::net::SocketAddrV4, hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>> = Default::default();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= sites {
                    break;
                }
                let p = posting(i, now);
                // Its holders: for each of its words, the 8 nodes picked for that word (as gateway.rs holders does).
                let mut to: Vec<std::net::SocketAddrV4> = Vec::new();
                for w in p.words.iter().take(24) {
                    for h in crate::explore::pick_holders(w, &nodes) {
                        if !to.contains(&h) {
                            to.push(h);
                        }
                    }
                }
                let body = serde_json::to_vec(&p).unwrap();
                for h in to {
                    if !pool.contains_key(&h) {
                        if let Some(s) = crate::explore::connect(std::net::SocketAddr::V4(h)).await {
                            pool.insert(h, s);
                        }
                    }
                    let ok = match pool.get_mut(&h) {
                        Some(s) => post(s, "/_grove/index", body.clone()).await.is_some(),
                        None => false,
                    };
                    if ok { deliveries.fetch_add(1, Ordering::Relaxed); } else { failed.fetch_add(1, Ordering::Relaxed); pool.remove(&h); }
                }
                sent.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            r = workers.join_next() => { if r.is_none() { break; } else { continue; } }
        }
        let n = sent.load(Ordering::Relaxed);
        println!("  {:>4.0}s: {n} sites posted ({:.0}/s), {} deliveries, {} failed, nodes' memory {:.0} MB",
            started.elapsed().as_secs_f64(), n as f64 / started.elapsed().as_secs_f64(), deliveries.load(Ordering::Relaxed), failed.load(Ordering::Relaxed), mem());
    }
    let n = sent.load(Ordering::Relaxed);
    let d = deliveries.load(Ordering::Relaxed);
    println!("Posted: {n} sites in {:.0} s ({:.0}/s); {d} deliveries ({:.1} holders a site), {} failed; nodes' memory {:.0} MB in all ({:.0} MB a node)",
        started.elapsed().as_secs_f64(), n as f64 / started.elapsed().as_secs_f64(), d as f64 / n.max(1) as f64, failed.load(Ordering::Relaxed), mem(), mem() / pids.len().max(1) as f64);
    // Searches the way a node searches: the holders of each word asked at once; is the right site among the results?
    let mut times = Vec::new();
    let (mut found_right, mut tried) = (0, 0);
    for k in 0..200u64 {
        let i = (k * 7_919_993) % n.max(1);
        let p = posting(i, now);
        let q = vec![p.words[2].clone(), p.words[3].clone()];
        let t = Instant::now();
        let mut asks = tokio::task::JoinSet::new();
        let mut holders: Vec<std::net::SocketAddrV4> = Vec::new();
        for w in &q {
            for h in crate::explore::pick_holders(w, &nodes) {
                if !holders.contains(&h) {
                    holders.push(h);
                }
            }
        }
        for h in holders {
            let body = serde_json::to_vec(&Query { q: q.clone() }).unwrap();
            asks.spawn(async move { crate::explore::post_to(std::net::SocketAddr::V4(h), "/_grove/search", body).await });
        }
        let mut sites_found = std::collections::HashSet::new();
        while let Some(Ok(Some(b))) = asks.join_next().await {
            for r in serde_json::from_slice::<Vec<Posting>>(&b).unwrap_or_default() {
                sites_found.insert(r.site);
            }
        }
        times.push(t.elapsed());
        tried += 1;
        if sites_found.contains(&p.site) {
            found_right += 1;
        }
    }
    println!("Searches across the network: 200, p50 {:.1} ms, p99 {:.1} ms; the searched site was among the results {found_right} of {tried} times",
        pctl(&mut times.clone(), 0.5), pctl(&mut times, 0.99));
    Ok(())
}

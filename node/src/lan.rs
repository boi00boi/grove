//! Finding Grove nodes on the same home or office network with no server at all: every node says "here I am" (its DHT port) to
//! a local multicast group once a minute and listens for others. A node that is alone in the DHT (no Internet, or every
//! start-up server unreachable) starts its DHT again from the nodes it hears, so computers on one network can find each
//! other's sites with nothing else. Heard nodes are also kept for the next start (grove-nodes.txt).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A group and port only Grove uses (administratively scoped: it never leaves the local network).
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 68, 78);
const PORT: u16 = 6772;

/// The nodes heard on this network (their DHT address), newest last, at most 64.
#[derive(Default)]
pub struct Lan(Mutex<Vec<SocketAddrV4>>);

impl Lan {
    pub fn nodes(&self) -> Vec<SocketAddrV4> {
        self.0.lock().unwrap().clone()
    }
    fn heard(&self, a: SocketAddrV4) -> bool {
        let mut v = self.0.lock().unwrap();
        let new = !v.contains(&a);
        // One entry per computer (a host cannot push its neighbours out by announcing many ports).
        v.retain(|x| x.ip() != a.ip());
        v.push(a);
        if v.len() > 64 {
            v.remove(0);
        }
        new
    }
}

fn socket() -> std::io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], PORT)).into())?;
    s.join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED)?;
    // Testing on one computer: the group on this computer itself.
    if crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) {
        let _ = s.join_multicast_v4(&GROUP, &Ipv4Addr::LOCALHOST);
        s.set_multicast_if_v4(&Ipv4Addr::LOCALHOST)?;
    }
    s.set_multicast_loop_v4(true)?;
    s.set_multicast_ttl_v4(1)?;
    s.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

/// Says "here I am" and listens, for as long as the node runs. `me` is this node's own id (to ignore its own message); `ip`,
/// testing only, the address its DHT is on.
pub async fn run(lan: Arc<Lan>, records: Arc<crate::records::Records>, dht_port: u16, _me: [u8; 32], ip: Option<Ipv4Addr>,
    vpn: Arc<std::sync::Mutex<crate::store::NodeSettings>>, known: Vec<String>, joined_locally: Arc<std::sync::atomic::AtomicBool>) {
    // VPN mode: silent on the local network (a café's Wi-Fi learns nothing), so the group is not even joined (joining sends
    // a report to the network). The socket is opened when VPN mode is off, and closed again when it is turned on.
    let vpn_on = || vpn.lock().unwrap().vpn;
    let mut warned = false;
    loop {
        while vpn_on() {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let Ok(sock) = socket() else {
            if !warned {
                println!("The home-network search could not start (UDP port {PORT} is in use).");
                warned = true;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        };
        warned = false;
        listen(&sock, &lan, &records, dht_port, ip, &vpn, &known, &joined_locally).await;
    }
}

/// Says "here I am" and listens on `sock` until VPN mode is turned on.
#[allow(clippy::too_many_arguments)]
async fn listen(sock: &tokio::net::UdpSocket, lan: &Arc<Lan>, records: &Arc<crate::records::Records>, dht_port: u16, ip: Option<Ipv4Addr>,
    vpn: &Arc<std::sync::Mutex<crate::store::NodeSettings>>, known: &[String], joined_locally: &Arc<std::sync::atomic::AtomicBool>) {
    let known = known.to_vec();
    // A random tag new at every start (only to recognise its own message): nothing that follows this computer between networks.
    let r = crate::store::random32();
    let r = &r[..8];
    let me: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let hello = match ip {
        Some(ip) => format!("GROVE {} {dht_port} {me} {ip}", crate::net::name()),
        None => format!("GROVE {} {dht_port} {me}", crate::net::name()),
    };
    let mut buf = [0u8; 256];
    let mut tick = tokio::time::interval(Duration::from_secs(45 + (r[0] as u64 % 30)));
    let mut last_rejoin = std::time::Instant::now() - Duration::from_secs(600);
    let mut last_reply = std::time::Instant::now() - Duration::from_secs(600);
    // Every 15 minutes after joining through local nodes: the usual ways in are tried again, so a local network can never
    // keep this node to itself.
    let mut escape = tokio::time::interval(Duration::from_secs(900));
    escape.tick().await;
    let mut check = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = check.tick() => {
                if vpn.lock().unwrap().vpn {
                    return;
                }
            }
            _ = escape.tick() => {
                if joined_locally.load(std::sync::atomic::Ordering::Relaxed) {
                    let from: Vec<String> = lan.nodes().iter().map(|a| a.to_string()).collect();
                    if records.rejoin(from, known.clone()).await.is_ok() && records.table_size() > lan.nodes().len() + 4 {
                        joined_locally.store(false, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            _ = tick.tick() => {
                if vpn.lock().unwrap().vpn {
                    return;
                }
                let _ = sock.send_to(hello.as_bytes(), (GROUP, PORT)).await;
            }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                let msg = String::from_utf8_lossy(&buf[..n]).to_string();
                let parts: Vec<&str> = msg.split_whitespace().collect();
                // Only nodes of this network.
                if parts.get(1) != Some(&crate::net::name().as_str()) {
                    continue;
                }
                let parts: Vec<&str> = std::iter::once(parts[0]).chain(parts.into_iter().skip(2)).collect();
                let (Some(&"GROVE"), Some(port), Some(id)) = (parts.first(), parts.get(1).and_then(|p| p.parse::<u16>().ok()), parts.get(2)) else { continue };
                if *id == me || port == 0 {
                    continue;
                }
                // Only from this network (a private, link-local or this computer's address), never from the Internet.
                let std::net::IpAddr::V4(from_ip) = from.ip() else { continue };
                if !(from_ip.is_private() || from_ip.is_link_local() || from_ip.is_loopback()) {
                    continue;
                }
                let at = match parts.get(3).and_then(|x| x.parse::<Ipv4Addr>().ok()) {
                    Some(stated) if crate::reach::ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) => stated,
                    _ => from_ip,
                };
                if lan.heard(SocketAddrV4::new(at, port)) {
                    println!("A Grove node on this network: {at}:{port}");
                    // Answer soon, so a node that just started hears this one without waiting a minute (at most every 10 s).
                    if vpn.lock().unwrap().vpn {
                        return;
                    }
                    if last_reply.elapsed() > Duration::from_secs(10) {
                        last_reply = std::time::Instant::now();
                        let _ = sock.send_to(hello.as_bytes(), (GROUP, PORT)).await;
                    }
                }
                // Alone in the DHT (knows no node at all): start it again with the nodes on this network added (at most
                // once a minute).
                if records.table_size() == 0 && last_rejoin.elapsed() > Duration::from_secs(60) {
                    last_rejoin = std::time::Instant::now();
                    let from: Vec<String> = lan.nodes().iter().map(|a| a.to_string()).collect();
                    match records.rejoin(from, known.clone()).await {
                        Ok(()) => {
                            joined_locally.store(true, std::sync::atomic::Ordering::Relaxed);
                            println!("Joined the DHT through the nodes on this network.");
                        }
                        Err(e) => println!("Could not join through this network: {e:#}"),
                    }
                }
            }
        }
    }
}

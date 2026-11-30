//! Being reachable from the Internet while behind a home router, with no relay: the node finds the addresses where other
//! computers can connect to it and publishes those.
//!  - IPv6: every global IPv6 address of this computer (no NAT on IPv6). Home routers usually still block incoming IPv6, so the
//!    node asks the router (UPnP IGDv2) to open a pinhole for its port.
//!  - IPv4 through the router: the node asks the router (UPnP) to forward its port, then publishes the router's public address.
//!  - IPv4 forwarded by hand: the address the DHT sees, if it is a real public one.
//! A shared address (carrier-grade NAT, 100.64.0.0/10) or a router behind another router cannot be reached over IPv4; it says so.

use igd_next::PortMappingProtocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

pub struct Reach {
    pub addrs: Vec<SocketAddr>,
    pub notes: Vec<String>,
}

const LEASE: u32 = 3600;

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let cgnat = o[0] == 100 && (64..128).contains(&o[1]);
    // "This network" (0.0.0.0/8), the IETF protocol block (192.0.0.0/24) and the benchmarking block (198.18.0.0/15).
    let this_network = o[0] == 0;
    let ietf = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let benchmarking = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || cgnat
        || this_network || ietf || benchmarking || ip.is_documentation() || o[0] >= 224)
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..128).contains(&o[1])
}

/// Testing only (grove-node run --allow-local): loopback and private addresses count as reachable, for a network on one computer.
pub static ALLOW_LOCAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// An address on the public Internet: never this computer, the home network, link-local, CGNAT or multicast. Nodes never
/// connect, send or punch to any other kind because someone else named it.
pub fn is_global(ip: IpAddr) -> bool {
    if ALLOW_LOCAL.load(std::sync::atomic::Ordering::Relaxed) {
        return !ip.is_unspecified() && !ip.is_multicast();
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Global unicast, but not documentation (2001:db8::/32), Teredo (2001::/32) or 6to4 (2002::/16), which can hide
            // private IPv4 addresses.
            s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0)) && s[0] != 0x2002
        }
    }
}

/// Global unicast IPv6 (2000::/3) addresses of this computer.
pub fn global_v6() -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let IpAddr::V6(ip) = i.ip() {
            if ip.segments()[0] & 0xe000 == 0x2000 && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// The local IPv4 address used to reach `to` (no packet is sent).
fn local_v4_toward(to: SocketAddr) -> Option<Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect(to).ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

pub async fn discover(port: u16, upnp: bool, dht_ip: Option<Ipv4Addr>, vpn: bool) -> Reach {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    let mut notes = Vec::new();
    // VPN mode: only the address the network sees; the router is never asked and IPv6 (which most VPNs do not carry) is left out.
    if vpn {
        match dht_ip {
            Some(ip) if is_public_v4(ip) => {
                addrs.push(SocketAddr::new(ip.into(), port));
                notes.push(format!("VPN mode: only {ip}:{port} is published, the address the network sees. With a VPN on, that is \
                    the VPN's; visitors reach your sites only if the VPN forwards port {port} to you. With no VPN on, it is your home address."));
            }
            _ => notes.push("VPN mode: the network has not shown an address yet.".into()),
        }
        notes.push("VPN mode: this computer's IPv6 addresses are not published, and the router is not asked.".into());
        return Reach { addrs, notes };
    }
    let v6 = global_v6();
    let mut v4_done = false;
    let mut pinholes = 0;

    if upnp {
        let mut options = igd_next::SearchOptions::default();
        options.timeout = Some(Duration::from_secs(4));
        match igd_next::aio::tokio::search_gateway(options).await {
            Ok(gw) => {
                // IPv4: forward the port on the router.
                match (gw.get_external_ip().await, local_v4_toward(gw.addr)) {
                    (Ok(IpAddr::V4(ext)), Some(local)) => {
                        let mapped = gw.add_port(PortMappingProtocol::TCP, port, SocketAddr::new(local.into(), port), LEASE, "Grove").await;
                        match mapped {
                            Ok(()) if is_public_v4(ext) => {
                                addrs.push(SocketAddr::new(ext.into(), port));
                                notes.push(format!("IPv4: the router forwards port {port} to this computer (public {ext})"));
                                v4_done = true;
                            }
                            Ok(()) if is_cgnat(ext) => notes.push(format!(
                                "IPv4: the router's own address {ext} is shared by your provider (carrier-grade NAT), so nobody can reach you over IPv4")),
                            Ok(()) => notes.push(format!(
                                "IPv4: the router's address {ext} is private: it sits behind another router, so IPv4 cannot reach you")),
                            Err(e) => notes.push(format!("IPv4: the router refused to forward port {port}: {e}")),
                        }
                    }
                    (Ok(other), _) => notes.push(format!("IPv4: the router reported {other}, not an IPv4 address")),
                    (Err(e), _) => notes.push(format!("IPv4: the router did not give its public address: {e}")),
                }
                // IPv6: ask the router's firewall to let this port in.
                for ip in &v6 {
                    match gw.add_pinhole(PortMappingProtocol::TCP, SocketAddrV6::new(*ip, port, 0, 0), LEASE).await {
                        Ok(_) => pinholes += 1,
                        Err(e) => {
                            notes.push(format!("IPv6: the router did not open its firewall for {ip} ({e}); IPv6 visitors may be blocked"));
                            break;
                        }
                    }
                }
            }
            Err(e) => notes.push(format!("UPnP: no router answered ({e}); forward TCP port {port} by hand if you are behind one")),
        }
    }

    for ip in &v6 {
        addrs.push(SocketAddr::new((*ip).into(), port));
    }
    if !v6.is_empty() {
        notes.push(match pinholes {
            0 if upnp => format!("IPv6: {} address(es) published; reachable only if your router lets port {port} in", v6.len()),
            0 => format!("IPv6: {} address(es) published", v6.len()),
            n => format!("IPv6: {} address(es) published; the router opened its firewall for {n}", v6.len()),
        });
    } else {
        notes.push("IPv6: this computer has no global IPv6 address".into());
    }

    if !v4_done {
        if let Some(ip) = dht_ip {
            if is_public_v4(ip) {
                addrs.push(SocketAddr::new(ip.into(), port));
                notes.push(format!("IPv4: published {ip}:{port}; reachable only if port {port} is forwarded to this computer"));
            } else if is_cgnat(ip) {
                notes.push(format!("IPv4: your provider shares {ip} among many customers (carrier-grade NAT); only IPv6 can reach you"));
            }
        }
    }
    Reach { addrs, notes }
}

/// Removes this node's IPv4 port forward from the router (when the node stops). IPv6 firewall openings expire within the hour.
pub async fn release(port: u16) {
    let mut options = igd_next::SearchOptions::default();
    options.timeout = Some(Duration::from_secs(3));
    if let Ok(gw) = igd_next::aio::tokio::search_gateway(options).await {
        if gw.remove_port(PortMappingProtocol::TCP, port).await.is_ok() {
            println!("Removed the router's forward of port {port}.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_ranges() {
        assert!(is_public_v4("8.8.8.8".parse().unwrap()));
        assert!(!is_public_v4("100.70.1.2".parse().unwrap()));
        assert!(is_cgnat("100.70.1.2".parse().unwrap()));
        assert!(!is_public_v4("192.168.1.1".parse().unwrap()));
    }
}

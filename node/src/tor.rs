//! Private mode through Tor: a visit leaves this computer through the Tor network (three volunteer relays), so the site's
//! computer, and anyone between, sees a Tor exit's address, not this computer's. It uses the Tor service already running on
//! this computer (`sudo apt install tor`; its SOCKS port 127.0.0.1:9050, or 9150 for Tor Browser's). Inside, this node runs its
//! own TLS 1.3 connection with the site's computer and checks the owner's proof as always, so Tor's relays see only encrypted
//! bytes. Finding a site's record still asks the DHT from this computer (the DHT runs over UDP, which Tor does not carry).

use anyhow::{Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Where Tor listens, if it does: the system service's port, then Tor Browser's.
pub async fn socks() -> Option<std::net::SocketAddr> {
    for port in [9050u16, 9150] {
        let a = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(Ok(_)) = tokio::time::timeout(std::time::Duration::from_millis(300), tokio::net::TcpStream::connect(a)).await {
            return Some(a);
        }
    }
    None
}

/// A TCP connection to `to` through Tor (SOCKS5, no password; a new circuit per site through Tor's own isolation by
/// username). The username is a hash of `isolate` (the site's id), so the site's id itself never goes to the Tor service.
pub async fn connect(socks: std::net::SocketAddr, to: std::net::SocketAddr, isolate: &str) -> Result<tokio::net::TcpStream> {
    let mut s = tokio::net::TcpStream::connect(socks).await?;
    // Username/password auth only to separate circuits per site (Tor's IsolateSOCKSAuth); nothing secret.
    s.write_all(&[5, 1, 2]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [5, 2] {
        bail!("Tor did not accept the connection");
    }
    let user = isolation_name(isolate);
    let user = user.as_bytes();
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user);
    auth.extend_from_slice(&[1, b'x']);
    s.write_all(&auth).await?;
    s.read_exact(&mut r).await?;
    if r[0] != 1 || r[1] != 0 {
        bail!("Tor did not accept the connection");
    }
    let mut req = vec![5, 1, 0];
    // IPv4 (also an IPv4 address written as IPv6) as type 1, IPv6 as type 4.
    match to.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => { req.push(1); req.extend_from_slice(&v4.octets()); }
        std::net::IpAddr::V6(v6) => { req.push(4); req.extend_from_slice(&v6.octets()); }
    }
    req.extend_from_slice(&to.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("Tor answered oddly");
    }
    if head[1] != 0 {
        bail!("{}", match head[1] {
            2 => "Tor's exit relays do not allow this address or port",
            3 | 4 => "the site's computer cannot be reached from the Internet",
            5 => "the site's computer refused the connection",
            6 => "the site's computer did not answer in time",
            _ => "Tor could not connect to it",
        });
    }
    let rest = match head[3] { 1 => 4 + 2, 4 => 16 + 2, 3 => { let mut n = [0u8; 1]; s.read_exact(&mut n).await?; n[0] as usize + 2 } _ => bail!("Tor answered oddly") };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).await?;
    Ok(s)
}

/// The SOCKS username for one site's circuits: hex of the first 16 bytes of SHA-256 of its id.
fn isolation_name(isolate: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(isolate.as_bytes())[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn isolation_name_is_hashed() {
        let n = super::isolation_name("some site id");
        assert_eq!(n.len(), 32);
        assert!(!n.contains("some"));
        assert_ne!(n, super::isolation_name("another site id"));
    }
}

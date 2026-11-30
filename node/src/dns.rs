//! Names ending in .d or .dec, without a port: a tiny DNS server on 127.0.0.1 answers every such name with 127.0.0.1, where the
//! gateway listens on port 80. The system resolver (systemd-resolved) sends only .d and .dec questions here, once `grove-node setup-dec`
//! has run (with the owner's password). Any other question gets REFUSED, so nothing else is ever answered from here.

use tokio::net::UdpSocket;

/// Below 1024, so no other program of any user can stand in for it while the node is stopped (the node's program may use it
/// after setup, like ports 80 and 443).
pub const PORT: u16 = 535;

/// The question's name (lower case, dot-separated) and where the question ends, or None.
fn question(q: &[u8]) -> Option<(String, usize)> {
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(q.get(i..i + len)?).to_ascii_lowercase());
        i += len;
    }
    q.get(i..i + 4)?;
    Some((labels.join("."), i + 4))
}

fn answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let (name, end) = question(q)?;
    let qtype = u16::from_be_bytes([q[end - 4], q[end - 3]]);
    let ours = crate::keys::ending_of(&name).is_some() || crate::keys::ENDINGS.contains(&name.as_str());
    let mut r = Vec::with_capacity(end + 16);
    r.extend_from_slice(&q[0..2]); // the question's ID
    let rd = q[2] & 0x01;
    r.push(0x84 | rd); // a response, authoritative, recursion as asked
    r.push(if ours { 0x00 } else { 0x05 }); // NOERROR, or REFUSED for anything not .d or .dec
    r.extend_from_slice(&[0, 1]); // one question
    let a = ours && qtype == 1;
    r.extend_from_slice(&[0, if a { 1 } else { 0 }, 0, 0, 0, 0]);
    r.extend_from_slice(&q[12..end]);
    if a {
        // The name (a pointer to the question), A, IN, 60 seconds, 127.0.0.1.
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    Some(r)
}

/// Whether the name server is answering (it needs the permission setup gives; a rebuild takes it away until build.sh or the
/// window gives it back).
pub static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub async fn run() {
    let Ok(sock) = UdpSocket::bind(("127.0.0.1", PORT)).await else {
        eprintln!("The .dec name server could not start on 127.0.0.1:{PORT}.");
        return;
    };
    RUNNING.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut buf = [0u8; 512];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        if let Some(r) = answer(&buf[..n]) {
            let _ = sock.send_to(&r, from).await;
        }
    }
}

/// Whether this computer sends .d and .dec questions to us (the setup has been done for both endings).
pub fn set_up() -> bool {
    std::fs::read_to_string(SETUP_FILE)
        .map(|t| t.contains(&format!("127.0.0.1:{PORT}")) && t.contains("~d ") && t.contains("~dec")).unwrap_or(false)
}

pub const SETUP_FILE: &str = "/etc/systemd/resolved.conf.d/grove.conf";

#[cfg(test)]
mod tests {
    /// A question for `name`, type A.
    fn ask(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }
    #[test]
    fn answers_d_and_dec_only() {
        for (name, ours) in [("shop.d", true), ("shop.dec", true), ("a.b.dec", true), ("shop.com", false), ("shop.dev", false), ("d.example", false)] {
            let r = super::answer(&ask(name)).unwrap();
            assert_eq!(r[3] & 0x0f, if ours { 0 } else { 5 }, "{name}");
            assert_eq!(u16::from_be_bytes([r[6], r[7]]), if ours { 1 } else { 0 }, "{name}");
            if ours {
                assert_eq!(&r[r.len() - 4..], &[127, 0, 0, 1]);
            }
        }
    }
}

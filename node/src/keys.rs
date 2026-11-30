//! Identity: one 24-word phrase; every site's key is derived from it. A site's address is its public key in z-base-32
//! (52 characters), so the address itself proves who the site belongs to.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

const ZBASE32: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Grove's two endings, like .com and .net: .d (the short one) and .dec. Names under each are separate; a site's 52-letter key
/// opens under both.
pub const ENDINGS: [&str; 2] = ["d", "dec"];

/// The ending of a name (".d" or ".dec"), if it has one of ours.
pub fn ending_of(name: &str) -> Option<&'static str> {
    ENDINGS.iter().copied().find(|e| name.ends_with(&format!(".{e}")))
}

/// A key written with or without an ending (abc….d, abc….dec, http://abc….d/), as the key.
pub fn key_from(text: &str) -> Option<[u8; 32]> {
    let t = text.trim().to_ascii_lowercase();
    let t = t.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string();
    let t = match ending_of(&t) { Some(e) => t[..t.len() - e.len() - 1].to_string(), None => t };
    decode_id(&t)
}

/// 32 bytes → 52 z-base-32 characters.
pub fn encode_id(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(52);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ZBASE32[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ZBASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// 52 z-base-32 characters → 32 bytes, or None.
pub fn decode_id(text: &str) -> Option<[u8; 32]> {
    if text.len() != 52 {
        return None;
    }
    let mut out = Vec::with_capacity(33);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = ZBASE32.iter().position(|&z| z == c.to_ascii_lowercase())? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    out.truncate(32);
    let key: [u8; 32] = out.try_into().ok()?;
    // One spelling per key (lowercase, unused bits zero): otherwise one site would have several browser origins.
    (encode_id(&key) == text).then_some(key)
}

/// A new 24-word phrase from the system's random source.
pub fn new_phrase() -> Result<String> {
    use std::io::Read;
    let mut entropy = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
    Ok(bip39::Mnemonic::from_entropy(&entropy)?.to_string())
}

/// The secret key of site number `index`, derived from the phrase.
pub fn site_secret(phrase: &str, index: u32) -> Result<[u8; 32]> {
    let mnemonic = bip39::Mnemonic::parse_normalized(phrase.trim()).context("this is not a valid 24-word phrase")?;
    if mnemonic.word_count() != 24 {
        bail!("the phrase must have 24 words");
    }
    let mut h = Sha256::new();
    h.update(mnemonic.to_seed(""));
    h.update(b"grove site key");
    h.update(index.to_be_bytes());
    let digest = h.finalize();
    Ok(digest.as_slice().try_into()?)
}

pub fn signing_key(secret: &[u8; 32]) -> mainline::SigningKey {
    mainline::SigningKey::from_bytes(secret)
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    signing_key(secret).verifying_key().to_bytes()
}

/// PKCS#8 (v1) of an Ed25519 secret key, for TLS.
pub fn pkcs8(secret: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    der.extend_from_slice(secret);
    der
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn id_round_trip() {
        let k = [7u8; 32];
        let id = encode_id(&k);
        assert_eq!(id.len(), 52);
        assert_eq!(decode_id(&id), Some(k));
    }

    #[test]
    fn one_spelling_per_key() {
        let id = encode_id(&[7u8; 32]);
        assert!(decode_id(&id.to_ascii_uppercase()).is_none());
        // The last character also carries 4 unused bits: any other value there is refused.
        let last = id.chars().last().unwrap();
        let other = "ybndrfg8ejkmcpqxot1uwisza345h769".chars().find(|c| *c != last).unwrap();
        let mut twisted = id.clone();
        twisted.pop();
        twisted.push(other);
        assert!(decode_id(&twisted).is_none() || decode_id(&twisted) != decode_id(&id));
        assert_eq!(key_from(&format!("HTTP://{}.D/", id.to_ascii_uppercase())), Some([7u8; 32]));
    }
}

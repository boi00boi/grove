//! https://<name>.d/ and https://<name>.dec/ in ordinary browsers. The node keeps its own certificate authority (made once, in its folder) that is
//! limited by X.509 name constraints to .d and .dec names only: even if its key leaked it could not stand in for any other site. The
//! owner trusts it once (`setup-https`, with their password); then the gateway answers on 127.0.0.1:443 with a certificate for
//! each .d or .dec name, made on first use. Between computers every connection was already encrypted and tied to the site's key; this
//! only gives the browser's own hop on this computer the padlock and the features browsers keep for secure pages.

use anyhow::{Context, Result};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, NameConstraints};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const CA_NAME: &str = "Grove .d and .dec names only (this computer)";
/// Where this computer's list of authorities takes ours, and the command that rebuilds the list: Debian and Ubuntu, openSUSE,
/// Fedora, Arch.
pub const SYSTEM_FILES: [(&str, &str); 4] = [
    ("/usr/local/share/ca-certificates/grove.crt", "update-ca-certificates"),
    ("/etc/pki/trust/anchors/grove.crt", "update-ca-certificates"),
    ("/etc/pki/ca-trust/source/anchors/grove.crt", "update-ca-trust"),
    ("/etc/ca-certificates/trust-source/anchors/grove.crt", "update-ca-trust"),
];

/// This computer's place for ours: the first whose folder and update command both exist.
pub fn system_file() -> Option<(&'static str, &'static str)> {
    let installed = |cmd: &str| ["/usr/sbin", "/usr/bin", "/sbin", "/bin"].iter().any(|d| Path::new(d).join(cmd).exists());
    SYSTEM_FILES.iter().copied().find(|(f, cmd)| Path::new(f).parent().is_some_and(|d| d.is_dir()) && installed(cmd))
}

pub struct LocalCa {
    issuer: Issuer<'static, KeyPair>,
    pub pem_path: PathBuf,
    cache: Mutex<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl std::fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalCa")
    }
}

fn this_year() -> i32 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    1970 + (secs / 31_556_952) as i32
}

/// Grove's authority certificate made here from its key, with the .d/.dec limits written in by this code (the root setup
/// uses this, so it never trusts a certificate file someone else could have swapped).
pub fn ca_pem_from_key(key_der: &[u8]) -> Result<String> {
    let key = KeyPair::try_from(key_der).context("the authority's key is not valid")?;
    Ok(ca_params()?.self_signed(&key)?.pem())
}

fn ca_params() -> Result<CertificateParams> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.distinguished_name.push(DnType::CommonName, CA_NAME);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    // Website certificates only.
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Only .d and .dec names, ever, and no IP address at all (so even a stolen key could never vouch for 192.168.1.1).
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: crate::keys::ENDINGS.iter().map(|e| GeneralSubtree::DnsName((*e).into())).collect(),
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_v4_prefix([0; 4], 0)),
            GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_v6_prefix([0; 16], 0)),
        ],
    });
    let y = this_year();
    p.not_before = rcgen::date_time_ymd(y - 1, 1, 1);
    p.not_after = rcgen::date_time_ymd(y + 10, 12, 31);
    Ok(p)
}

impl LocalCa {
    /// The node's authority (grove-ca.key, readable by the owner only): read from its folder, or made the first time. For .d
    /// and .dec only, no IP addresses, website certificates only.
    pub fn load(home: &Path) -> Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let key_path = home.join("grove-ca.key");
        let pem_path = home.join("grove-ca.pem");
        let key = match std::fs::read(&key_path) {
            Ok(der) if pem_path.exists() => {
                let key = KeyPair::try_from(der.as_slice()).context("the authority's key is not valid")?;
                // The certificate is made again from the key at every start, so it always carries the current name and limits.
                std::fs::write(&pem_path, ca_params()?.self_signed(&key)?.pem())?;
                key
            }
            _ => {
                let key = KeyPair::generate()?;
                let cert = ca_params()?.self_signed(&key)?;
                std::fs::create_dir_all(home)?;
                let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&key_path)?;
                std::io::Write::write_all(&mut f, &key.serialize_der())?;
                std::fs::write(&pem_path, cert.pem())?;
                key
            }
        };
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        Ok(LocalCa { issuer: Issuer::new(ca_params()?, key), pem_path, cache: Mutex::new(HashMap::new()) })
    }

    /// A certificate for `name` (ending in .d or .dec), made once per run.
    fn leaf(&self, name: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if let Some(c) = self.cache.lock().unwrap().get(name) {
            return Some(c.clone());
        }
        let make = || -> Result<Arc<rustls::sign::CertifiedKey>> {
            let key = KeyPair::generate()?;
            let mut p = CertificateParams::new(vec![name.to_string()])?;
            p.distinguished_name.push(DnType::CommonName, name);
            p.is_ca = IsCa::ExplicitNoCa;
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let y = this_year();
            p.not_before = rcgen::date_time_ymd(y - 1, 1, 1);
            p.not_after = rcgen::date_time_ymd(y + 1, 12, 31);
            let cert = p.signed_by(&key, &self.issuer)?;
            let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
            let signer = rustls::crypto::ring::sign::any_supported_type(&der)?;
            Ok(Arc::new(rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signer)))
        };
        let c = make().ok()?;
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= 1000 {
            cache.clear();
        }
        cache.insert(name.to_string(), c.clone());
        Some(c)
    }

    pub fn server_config(self: &Arc<Self>) -> Result<rustls::ServerConfig> {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(ByName(self.clone())));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }

    /// A client that trusts only this authority (the node's own check of https://<name>.dec/).
    pub fn client_config(&self) -> Result<rustls::ClientConfig> {
        let pem = std::fs::read(&self.pem_path)?;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
            roots.add(c?)?;
        }
        Ok(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }
}

#[derive(Debug)]
struct ByName(Arc<LocalCa>);

impl rustls::server::ResolvesServerCert for ByName {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        if crate::keys::ending_of(&name).is_none() || name.len() > 253 {
            return None;
        }
        self.0.leaf(&name)
    }
}

/// Whether this computer's own list of authorities holds ours (what `setup-https` writes).
pub fn system_trusts() -> bool {
    SYSTEM_FILES.iter().any(|(f, _)| Path::new(f).exists())
}

/// Whether the authority this computer trusts is the node's current one: its certificate holds this node's public key.
pub fn system_trusts_current(ca: &LocalCa) -> bool {
    use rustls::pki_types::pem::PemObject;
    let Some(pem) = SYSTEM_FILES.iter().find_map(|(f, _)| std::fs::read(f).ok()) else { return false };
    let public = ca.public_key();
    rustls::pki_types::CertificateDer::pem_slice_iter(&pem).flatten()
        .any(|c| c.as_ref().windows(public.len()).any(|w| w == public.as_slice()))
}

impl LocalCa {
    pub fn public_key(&self) -> Vec<u8> {
        use rcgen::PublicKeyData;
        self.issuer.key().der_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The authority vouches for .d names, and a certificate it signs for any other name is refused by a standard verifier
    /// (its name constraints hold), as browsers do.
    #[test]
    fn only_d_and_dec() {
        use rustls::client::danger::ServerCertVerifier;
        let dir = std::env::temp_dir().join(format!("grove-ca-test-{}", std::process::id()));
        let ca = Arc::new(LocalCa::load(&dir).unwrap());
        let mut roots = rustls::RootCertStore::empty();
        let pem = std::fs::read(&ca.pem_path).unwrap();
        for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
            roots.add(c.unwrap()).unwrap();
        }
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(rustls::crypto::ring::default_provider()))
            .build().unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let good = ca.leaf("shop.d").unwrap();
        assert!(verifier.verify_server_cert(&good.cert[0], &[], &rustls::pki_types::ServerName::try_from("shop.d").unwrap(), &[], now).is_ok());
        let bad = ca.leaf("example.com").unwrap();
        assert!(verifier.verify_server_cert(&bad.cert[0], &[], &rustls::pki_types::ServerName::try_from("example.com").unwrap(), &[], now).is_err());
        // The root setup's own certificate from the same key: the same limits.
        let key = std::fs::read(dir.join("grove-ca.key")).unwrap();
        assert!(ca_pem_from_key(&key).unwrap().contains("BEGIN CERTIFICATE"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

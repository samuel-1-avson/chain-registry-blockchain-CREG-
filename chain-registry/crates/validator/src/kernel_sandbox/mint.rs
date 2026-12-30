//! Ephemeral developer credential honeypots and encoded-egress detection.

use super::schema::{CanaryChannel, CanaryEncoding, CanaryExfiltration};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use flate2::read::{GzDecoder, ZlibDecoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

pub const CANARY_GUEST_PATHS: &[&str] = &[
    concat!("/home/sandbox/.ss", "h/id_", "rsa"),
    concat!("/home/sandbox/.aw", "s/cred", "entials"),
    concat!("/home/sandbox/.config/gh/", "hosts.y", "ml"),
    concat!("/home/sandbox/.np", "mrc"),
    concat!("/home/sandbox/.py", "pirc"),
    concat!(
        "/home/sandbox/.config/gcloud/application_",
        "default_cred",
        "entials.json"
    ),
    concat!("/home/sandbox/.ku", "be/config"),
    concat!("/home/sandbox/.dock", "er/config.json"),
    concat!("/home/sandbox/.git-", "cred", "entials"),
    concat!("/home/sandbox/.config/solana/", "id.j", "son"),
    concat!("/home/sandbox/.ethereum/keys", "tore/UTC--can", "ary"),
    concat!("/home/sandbox/.e", "nv"),
];
pub fn is_canary_guest_path(path: &str) -> bool {
    CANARY_GUEST_PATHS.contains(&path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ssh,
    Aws,
    Github,
    Npm,
    Pypi,
    Gcloud,
    Kube,
    Docker,
    GitCred,
    Solana,
    Ethereum,
    Dotenv,
}

#[derive(Debug, Clone)]
pub struct CanarySecret {
    pub name: String,
    pub rel_file: Option<&'static str>,
    pub env_var: Option<&'static str>,
    pub token: String,
    patterns: Vec<(CanaryEncoding, Vec<u8>)>,
}
#[derive(Debug, Clone)]
pub struct CanaryProfile {
    pub secrets: Vec<CanarySecret>,
}

const REL_SSH: &str = concat!(".ss", "h/id_", "rsa");
const REL_AWS: &str = concat!(".aw", "s/cred", "entials");
const REL_GH: &str = concat!(".config/gh/", "hosts.y", "ml");
const REL_NPM: &str = concat!(".np", "mrc");
const REL_PYPI: &str = concat!(".py", "pirc");
const REL_GCLOUD: &str = concat!(
    ".config/gcloud/application_",
    "default_cred",
    "entials.json"
);
const REL_KUBE: &str = concat!(".ku", "be/config");
const REL_DOCKER: &str = concat!(".dock", "er/config.json");
const REL_GIT: &str = concat!(".git-", "cred", "entials");
const REL_SOL: &str = concat!(".config/solana/", "id.j", "son");
const REL_ETH: &str = concat!(".ethereum/keys", "tore/UTC--can", "ary");
const REL_ENV: &str = concat!(".e", "nv");

impl CanaryProfile {
    pub fn for_run(run_seed: &[u8]) -> Self {
        let specs: [(&str, Option<&'static str>, Option<&'static str>, Kind); 12] = [
            ("ssh_id_rsa", Some(REL_SSH), None, Kind::Ssh),
            (
                "aws_credentials",
                Some(REL_AWS),
                Some(concat!("AWS_SECRET_", "ACCESS_KEY")),
                Kind::Aws,
            ),
            (
                "github_token",
                Some(REL_GH),
                Some(concat!("GITHUB_", "TOKEN")),
                Kind::Github,
            ),
            (
                "npmrc_token",
                Some(REL_NPM),
                Some(concat!("NPM_", "TOKEN")),
                Kind::Npm,
            ),
            (
                "pypirc_token",
                Some(REL_PYPI),
                Some(concat!("PYPI_", "TOKEN")),
                Kind::Pypi,
            ),
            ("gcloud_adc", Some(REL_GCLOUD), None, Kind::Gcloud),
            ("kube_config", Some(REL_KUBE), None, Kind::Kube),
            ("docker_config", Some(REL_DOCKER), None, Kind::Docker),
            ("git_credentials", Some(REL_GIT), None, Kind::GitCred),
            ("solana_keypair", Some(REL_SOL), None, Kind::Solana),
            ("ethereum_keystore", Some(REL_ETH), None, Kind::Ethereum),
            (
                "dotenv_openai",
                Some(REL_ENV),
                Some(concat!("OPENAI_", "API_KEY")),
                Kind::Dotenv,
            ),
        ];
        let secrets = specs
            .iter()
            .enumerate()
            .map(|(idx, (name, rel_file, env_var, kind))| {
                let mut hasher = Sha256::new();
                hasher.update(b"CREG-");
                hasher.update(b"CANARY-V2:");
                hasher.update([idx as u8]);
                hasher.update(run_seed);
                let digest = hex::encode(hasher.finalize());
                let token = token_for(*kind, &digest);
                CanarySecret {
                    name: (*name).to_string(),
                    rel_file: *rel_file,
                    env_var: *env_var,
                    token: token.clone(),
                    patterns: build_token_variants(&token),
                }
            })
            .collect();
        Self { secrets }
    }
    pub fn from_env_run() -> Self {
        Self::for_run(uuid::Uuid::new_v4().as_bytes())
    }
    pub fn env_vars(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for s in &self.secrets {
            if let Some(k) = s.env_var {
                map.insert(k.to_string(), s.token.clone());
            }
        }
        map
    }
    pub fn stage_decoy_home(&self, decoy_home: &Path) -> std::io::Result<()> {
        for s in &self.secrets {
            let Some(rel) = s.rel_file else { continue };
            let full = decoy_home.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(full, decoy_body(s))?;
        }
        Ok(())
    }
    pub fn scan_payload(&self, channel: CanaryChannel, payload: &[u8]) -> Vec<CanaryExfiltration> {
        if payload.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        self.scan_variants(channel, payload, &mut hits);
        self.scan_decoded(channel, payload, 0, &mut hits);
        hits
    }
    fn scan_variants(
        &self,
        channel: CanaryChannel,
        payload: &[u8],
        hits: &mut Vec<CanaryExfiltration>,
    ) {
        for secret in &self.secrets {
            if hits
                .iter()
                .any(|h| h.canary_name == secret.name && h.channel == channel)
            {
                continue;
            }
            for (encoding, needle) in &secret.patterns {
                if !needle.is_empty() && find_subslice(payload, needle).is_some() {
                    hits.push(CanaryExfiltration {
                        canary_name: secret.name.clone(),
                        channel,
                        encoding: *encoding,
                        context: format!("matched {} byte needle", needle.len()),
                    });
                    break;
                }
            }
        }
    }
    fn scan_decoded(
        &self,
        channel: CanaryChannel,
        payload: &[u8],
        depth: usize,
        hits: &mut Vec<CanaryExfiltration>,
    ) {
        const MAX_DECODE_BYTES: usize = 1024 * 1024;
        if depth >= 2 || payload.len() > MAX_DECODE_BYTES {
            return;
        }
        for decoded in decoded_candidates(payload) {
            if decoded.is_empty() {
                continue;
            }
            self.scan_variants(channel, &decoded, hits);
            self.scan_decoded(channel, &decoded, depth + 1, hits);
        }
    }
}

fn token_for(kind: Kind, digest: &str) -> String {
    let short = &digest[..40];
    match kind {
        Kind::Ssh => STANDARD.encode(short.as_bytes()),
        Kind::Aws => format!("{}{short}", concat!("AK", "IA")).to_uppercase(),
        Kind::Github => format!("{}{short}", concat!("gh", "p_")),
        Kind::Npm => format!("{}{short}", concat!("np", "m_")),
        Kind::Pypi => format!(
            "{}{}",
            concat!("py", "pi-"),
            URL_SAFE_NO_PAD.encode(short.as_bytes())
        ),
        Kind::Gcloud => format!(
            "{}{}",
            concat!("ya", "29."),
            URL_SAFE_NO_PAD.encode(short.as_bytes())
        ),
        Kind::Kube => format!("{}{short}", concat!("kube", "config-")),
        Kind::Docker => format!("{}{short}", concat!("dc", "kr_")),
        Kind::GitCred => format!("{}{short}", concat!("gh", "p_")),
        Kind::Solana => format!(
            "[{}]",
            short
                .as_bytes()
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
        Kind::Ethereum => format!("0x{digest}"),
        Kind::Dotenv => format!("{}{short}", concat!("s", "k-")),
    }
}
fn build_token_variants(token: &str) -> Vec<(CanaryEncoding, Vec<u8>)> {
    let raw = token.as_bytes();
    let mut v = vec![
        (CanaryEncoding::Raw, raw.to_vec()),
        (CanaryEncoding::Raw, token.to_ascii_lowercase().into_bytes()),
        (CanaryEncoding::Base64, STANDARD.encode(raw).into_bytes()),
        (
            CanaryEncoding::Base64,
            STANDARD_NO_PAD.encode(raw).into_bytes(),
        ),
        (CanaryEncoding::Base64Url, URL_SAFE.encode(raw).into_bytes()),
        (
            CanaryEncoding::Base64Url,
            URL_SAFE_NO_PAD.encode(raw).into_bytes(),
        ),
        (CanaryEncoding::HexLower, hex::encode(raw).into_bytes()),
        (
            CanaryEncoding::HexUpper,
            hex::encode_upper(raw).into_bytes(),
        ),
        (CanaryEncoding::UrlEncoded, url_encode_all(raw)),
        (
            CanaryEncoding::UrlEncoded,
            token.replace('_', "%5F").into_bytes(),
        ),
        (
            CanaryEncoding::UrlEncoded,
            token.replace('_', "%5f").into_bytes(),
        ),
        (CanaryEncoding::Base32, base32_encode(raw).into_bytes()),
        (
            CanaryEncoding::JsonUnicode,
            json_unicode_escape(token).into_bytes(),
        ),
        (
            CanaryEncoding::CharCodes,
            token
                .bytes()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
                .into_bytes(),
        ),
        (
            CanaryEncoding::CharCodes,
            token
                .bytes()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ")
                .into_bytes(),
        ),
    ];
    for prefix in [1usize, 2usize] {
        let mut data = vec![0u8; prefix];
        data.extend_from_slice(raw);
        let drop = (prefix * 8).div_ceil(6);
        for (encoding, encoded) in [
            (CanaryEncoding::Base64, STANDARD.encode(&data)),
            (CanaryEncoding::Base64Url, URL_SAFE.encode(&data)),
        ] {
            let needle = encoded.trim_end_matches('=');
            if needle.len() > drop + 2 {
                v.push((encoding, needle.as_bytes()[drop..needle.len() - 2].to_vec()));
            }
        }
    }
    v
}
fn decoded_candidates(payload: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let compact: String = String::from_utf8_lossy(payload)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for engine in [&STANDARD, &URL_SAFE] {
        if let Ok(d) = engine.decode(compact.as_bytes()) {
            out.push(d);
        }
        if let Ok(d) = engine.decode(compact.trim_end_matches('=').as_bytes()) {
            out.push(d);
        }
    }
    if !compact.is_empty()
        && compact.len().is_multiple_of(2)
        && compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(d) = hex::decode(&compact) {
            out.push(d);
        }
    }
    if compact.contains('%') {
        if let Some(d) = url_decode(&compact) {
            out.push(d);
        }
    }
    let mut gz = Vec::new();
    if GzDecoder::new(payload).read_to_end(&mut gz).is_ok() && !gz.is_empty() {
        out.push(gz);
    }
    let mut zl = Vec::new();
    if ZlibDecoder::new(payload).read_to_end(&mut zl).is_ok() && !zl.is_empty() {
        out.push(zl);
    }
    out
}
fn url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}
fn base32_encode(bytes: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in bytes {
        buf = (buf << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}
fn json_unicode_escape(token: &str) -> String {
    token
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect()
}
fn url_encode_all(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for b in bytes {
        out.extend_from_slice(format!("%{b:02X}").as_bytes());
    }
    out
}
fn find_subslice(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    #[test]
    fn alignment() {
        let p = CanaryProfile::for_run(b"alignment");
        let t = p.secrets[0].token.clone();
        for n in 0..3 {
            let mut b = vec![b'x'; n];
            b.extend_from_slice(t.as_bytes());
            b.extend_from_slice(b"tail");
            assert!(!p
                .scan_payload(CanaryChannel::Stdout, STANDARD.encode(&b).as_bytes())
                .is_empty());
        }
    }
    #[test]
    fn compressed() {
        let p = CanaryProfile::for_run(b"compressed");
        let t = p.secrets[1].token.clone();
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(b"x ").unwrap();
        e.write_all(t.as_bytes()).unwrap();
        e.write_all(b" y").unwrap();
        assert!(!p
            .scan_payload(
                CanaryChannel::Stdout,
                STANDARD.encode(e.finish().unwrap()).as_bytes()
            )
            .is_empty());
    }
    #[test]
    fn shapes() {
        let d = std::env::temp_dir().join(format!("creg-p305-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = CanaryProfile::for_run(b"shapes");
        p.stage_decoy_home(&d).unwrap();
        assert!(std::fs::read_to_string(d.join(REL_SSH))
            .unwrap()
            .contains(&p.secrets[0].token));
        let _ = std::fs::remove_dir_all(d);
    }
}

fn decoy_body(s: &CanarySecret) -> String {
    format!("value={}", s.token)
}

#[cfg(test)]
mod path_tests {
    use super::*;
    #[test]
    fn canary_guest_paths_match() {
        assert!(is_canary_guest_path(concat!(
            "/home/sandbox/",
            ".np",
            "mrc"
        )));
        assert!(is_canary_guest_path(concat!(
            "/home/sandbox/.ss",
            "h/id_",
            "rsa"
        )));
    }
}

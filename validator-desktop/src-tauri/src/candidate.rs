//! Keep profile decryption and Docker access inside the bundled CLI.
use crate::command::{run_bounded, BoundedOutput, START_DEADLINE};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Inspect,
    Export,
    Start,
    Stop,
}

// Deserialize only the public fields. Raw child streams never enter WebView state or logs.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublicProfile {
    profile_id: String,
    identity_verified: bool,
    node_id: String,
    chain_id: String,
    genesis_commitment: String,
    eth_address: String,
    ed25519_sha256: String,
    ml_dsa_44_sha256: String,
    runtime: Option<Runtime>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Runtime {
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
}

fn arguments(
    action: Action,
    name: &str,
    file: &str,
    expected: Option<&str>,
) -> Result<Vec<String>, String> {
    if name.is_empty()
        || name.len() > 128
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || name.ends_with('.')
        || !Path::new(file).is_absolute()
        || file.starts_with(['\\', '/']) && cfg!(windows)
        || file.chars().any(char::is_control)
    {
        return Err("Use a local profile name and absolute file path".into());
    }
    let verb = match action {
        Action::Inspect => "inspect",
        Action::Start => "start",
        Action::Stop => "stop",
        Action::Export => "export",
    };
    let mut args = [
        "validator",
        "candidate",
        verb,
        "--profile",
        name,
        "--passphrase-file",
        file,
        "--json",
    ]
    .map(String::from)
    .to_vec();
    match (action, expected) {
        (Action::Stop, Some(id))
            if id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
        {
            args.extend(["--expected-container".into(), id.into()])
        }
        (Action::Stop, _) | (_, Some(_)) => {
            return Err("Inspect the current container first".into())
        }
        (Action::Export, None) => {
            let dir = dirs::download_dir()
                .filter(|p| p.is_dir())
                .ok_or("Downloads unavailable")?;
            let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%3fZ");
            let out = dir.join(format!("creg-{name}-{stamp}.json"));
            args.extend([
                "--out".into(),
                out.to_str().ok_or("Invalid destination")?.into(),
            ]);
        }
        _ => {}
    }
    Ok(args)
}

fn decode(out: &BoundedOutput, name: &str) -> Result<PublicProfile, String> {
    if !out.success || out.truncated {
        return Err(match out.code {
            Some(code) if code != 0 => format!("Candidate CLI exit code {code}"),
            _ => "Incomplete candidate result".into(),
        });
    }
    let public: PublicProfile =
        serde_json::from_str(&out.stdout).map_err(|_| "Invalid candidate result")?;
    if !public.identity_verified || public.profile_id != name {
        return Err("Profile verification failed".into());
    }
    Ok(public)
}

pub async fn run(
    action: Action,
    name: &str,
    file: &str,
    expected: Option<&str>,
) -> Result<PublicProfile, String> {
    if matches!(action, Action::Start | Action::Stop)
        && !cfg!(all(target_os = "linux", target_arch = "x86_64"))
    {
        return Err("Local Linux x86_64 host required".into());
    }
    let args = arguments(action, name, file, expected)?;
    let cli = crate::buildinfo::bundled_cli_path().ok_or("Bundled CLI unavailable")?;
    let out = run_bounded(
        cli.to_str().ok_or("Invalid CLI path")?,
        args,
        START_DEADLINE,
        16 * 1024,
    )
    .await
    .map_err(|_| "Candidate CLI unavailable or timed out. Inspect before retrying.")?;
    decode(&out, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constrain_action_and_file_arguments() {
        let path = std::env::temp_dir().join("file with spaces");
        let path = path.to_str().unwrap();
        for bad in ["", ".", "../one", "--help", "one/two", "one."] {
            assert!(arguments(Action::Inspect, bad, path, None).is_err());
        }
        assert!(arguments(Action::Inspect, "one", "relative", None).is_err());
        assert!(arguments(Action::Stop, "one", path, None).is_err());
        assert!(arguments(Action::Stop, "one", path, Some("short")).is_err());
        let id = "a".repeat(64);
        assert!(arguments(Action::Start, "one", path, Some(&id)).is_err());
        let args = arguments(Action::Stop, "one", path, Some(&id)).unwrap();
        assert_eq!(
            args,
            [
                "validator",
                "candidate",
                "stop",
                "--profile",
                "one",
                "--passphrase-file",
                path,
                "--json",
                "--expected-container",
                &id
            ]
        );
    }

    #[test]
    fn errors_do_not_echo_child_output() {
        let mut out = BoundedOutput {
            success: false,
            code: Some(23),
            stdout: "fixture".into(),
            stderr: "private marker".into(),
            truncated: false,
        };
        let error = decode(&out, "one").unwrap_err();
        assert!(error.contains("23"));
        assert!(!error.contains("marker") && !error.contains("fixture"));
        out.success = true;
        out.code = Some(0);
        out.stdout = serde_json::json!({
            "profile_id":"one","identity_verified":true,"node_id":"node","chain_id":"network",
            "genesis_commitment":"genesis","eth_address":"wallet","ed25519_sha256":"ed",
            "ml_dsa_44_sha256":"pq","runtime":null,"unknown":"private marker"
        })
        .to_string();
        assert!(decode(&out, "two").is_err());
        let public = decode(&out, "one").unwrap();
        assert!(!serde_json::to_string(&public).unwrap().contains("marker"));
        out.truncated = true;
        assert!(decode(&out, "one").is_err());
    }
}

//! Throwaway test client: send every given npm tarball to creg-sandboxd at the same time.
use sha2::{Digest, Sha256};
use std::time::Instant;
use validator::sandbox::SandboxResult;
use zone_ipc::*;

#[tokio::main]
async fn main() {
    let inbox = std::env::var("CREG_SANDBOX_INBOX_DIR").unwrap();
    let mut jobs = Vec::new();
    for path in std::env::args().skip(1) {
        let inbox = inbox.clone();
        jobs.push(tokio::spawn(async move {
            let bytes = std::fs::read(&path).unwrap();
            let hash = hex::encode(Sha256::digest(&bytes));
            std::fs::write(format!("{inbox}/{hash}"), &bytes).unwrap();
            let file = path.rsplit('/').next().unwrap();
            let (eco, name) = match file.strip_suffix(".tar.gz") {
                Some(name) => ("pypi", name.to_string()),
                None => ("npm", file.trim_end_matches(".tgz").to_string()),
            };
            let endpoint = ZoneEndpoint::parse(&std::env::var("CREG_SANDBOX_IPC_ADDR").unwrap()).unwrap();
            let key = ZoneLinkKey::from_hex(&std::env::var("CREG_SANDBOX_LINK_KEY").unwrap()).unwrap();
            let client = ZoneIpcClient::with_link_key(ZoneId::Consensus, ZoneId::Sandbox, endpoint, key);
            let request = ZoneRequest::RunSandbox {
                package_canonical: format!("{eco}:{name}@1.0.0"),
                content_hash: hash.clone(),
                artifact_ref: hash,
                manifest_json: serde_json::to_string(&common::PackageManifest::default()).unwrap(),
                policy_bundle_id: String::new(),
                phase_plan_id: "test".into(),
                trigger_spec_json: None,
            };
            let start = Instant::now();
            let line = match client.call(next_request_id(), &request).await {
                Ok(ZoneResponse::SandboxRunResult { result_json, .. }) => {
                    let result: SandboxResult = serde_json::from_str(&result_json).unwrap();
                    let mut hosts = result.observed_network_hosts.clone();
                    hosts.sort();
                    hosts.dedup();
                    format!("ran, network evidence: {hosts:?}, run took {} ms", result.metrics.wall_time_ms)
                }
                Ok(ZoneResponse::Error { code, message }) => format!("REFUSED {code}: {message}"),
                other => format!("unexpected: {other:?}"),
            };
            println!("{name:<10} answered after {:>6} ms  {line}", start.elapsed().as_millis());
        }));
    }
    for job in jobs {
        job.await.unwrap();
    }
}

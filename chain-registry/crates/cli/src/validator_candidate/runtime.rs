//! Candidate lifecycle. Only immutable container IDs are ever started or stopped.
use super::*;
use std::{process::Stdio, time::Duration};
use tokio::{process::Command as Process, time::timeout};

mod launch;
#[cfg(test)]
use launch::check_env;
pub(super) use launch::{host_configuration, verify_data_mount_path};
pub(crate) use launch::{runtime_container_args, runtime_seccomp};
#[cfg(test)]
mod tests;

#[derive(Serialize)]
pub(super) struct Snapshot {
    pub(super) state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
}

impl Snapshot {
    fn idle(state: &'static str) -> Self {
        Self {
            state,
            container_id: None,
        }
    }
}

pub(super) fn check_environment() -> Result<()> {
    for name in [
        "NODE_ID",
        "CUSTOM_KEY",
        "CREG_SPEC_SIGNATURE_URL",
        "CREG_VALIDATOR_ADMISSION_KEY",
        "CREG_VALIDATOR_KEY",
        "CREG_VALIDATOR_KEY_FILE",
        "CREG_VALIDATOR_PQ_KEY",
        "CREG_VALIDATOR_PQ_KEY_FILE",
        "CREG_VALIDATOR_PQ_KEY_NEXT_FILE",
        "CREG_IS_VALIDATOR",
        "CREG_NODE_ID",
        "CREG_CHAIN_ID",
        "CREG_CHAIN_SPEC_URL",
        "CREG_DATA_DIR",
        "CREG_ADMISSION_AUTO_ACTIVATE",
        "CREG_ONBOARDING_KEY_FILE",
        "CREG_DEV_SANDBOX",
        "CREG_SECRETS_BACKEND",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
    ] {
        ensure!(
            std::env::var_os(name).is_none(),
            "Conflicting validator environment: unset {name}"
        );
    }
    Ok(())
}

fn lock(path: &Path) -> Result<fs::File> {
    let file = fs::File::open(path)?;
    file.try_lock()
        .context("Another process is managing this profile")?;
    Ok(file)
}

fn valid_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

trait Engine {
    async fn command(&self, args: &[&str]) -> Result<String>;
    async fn health(&self, id: &str, node: &str) -> Result<bool>;
}

struct Docker;

fn checked_health(
    node: &str,
    health: &serde_json::Value,
    stats: &serde_json::Value,
) -> Result<bool> {
    use crate::validator_preflight::{check_api_stats, NetworkStats};
    ensure!(
        health["status"] == "ok" && health["node_id"] == node,
        "Unexpected local candidate identity"
    );
    let stats: NetworkStats = serde_json::from_value(stats.clone())
        .map_err(|_| anyhow::anyhow!("Invalid candidate network response"))?;
    check_api_stats(&stats)?;
    health["is_validator"]
        .as_bool()
        .context("Missing runtime role")
}

impl Engine for Docker {
    async fn command(&self, args: &[&str]) -> Result<String> {
        // Never let a Docker context, SSH endpoint or environment override select another host.
        let output = timeout(
            Duration::from_secs(45),
            Process::new("docker")
                .env_remove("DOCKER_CONTEXT")
                .env_remove("DOCKER_HOST")
                .env_remove("DOCKER_TLS_VERIFY")
                .args(["--host", "unix:///var/run/docker.sock"])
                .args(args)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("Local Docker operation timed out")??;
        ensure!(
            output.status.success(),
            "Local Docker {} failed ({}). Check the local engine, image and mounts.",
            args[0],
            output.status
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    async fn health(&self, id: &str, node: &str) -> Result<bool> {
        let addr: std::net::SocketAddr = self
            .command(&["port", id, "8081/tcp"])
            .await?
            .parse()
            .context("Missing local HTTP binding")?;
        ensure!(addr.ip().is_loopback(), "Candidate HTTP port must be local");
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?;
        let get = |path: &'static str| {
            let request = client.get(format!("http://{addr}{path}"));
            async move {
                let mut response = request.send().await?.error_for_status()?;
                ensure!(response.status().is_success(), "HTTP request failed");
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        bytes.len() + chunk.len() <= 256 * 1024,
                        "Oversized response"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                Ok::<serde_json::Value, anyhow::Error>(serde_json::from_slice(&bytes)?)
            }
        };
        for _ in 0..30 {
            if let (Ok(health), Ok(stats)) =
                tokio::join!(get("/v1/health"), get("/v1/public/chain/stats"))
            {
                return checked_health(node, &health, &stats);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        anyhow::bail!("Candidate did not return verified health and network statistics")
    }
}

struct Runtime<'a, E> {
    engine: &'a E,
    dir: &'a Path,
    binding: &'a str,
    node: &'a str,
}

impl<E: Engine> Runtime<'_, E> {
    fn record(&self, id: &str) -> Result<()> {
        ensure!(valid_id(id), "Invalid Docker container ID");
        let mut tmp = tempfile::NamedTempFile::new_in(self.dir)?;
        writeln!(tmp, "{id}")?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.dir.join("container.id"))?;
        Ok(())
    }

    async fn current(&self) -> Result<Option<String>> {
        let filter = format!("label=dev.creg.candidate={}", self.binding);
        let running = self
            .engine
            .command(&["ps", "--no-trunc", "--quiet", "--filter", &filter])
            .await?;
        let path = self.dir.join("container.id");
        if !path.try_exists()? {
            ensure!(
                running.is_empty(),
                "Untracked running candidate, refusing management"
            );
            return Ok(None);
        }
        check_private(&path, false)?;
        let text = bounded_read(&path, 128)?;
        let id = std::str::from_utf8(&text)?.trim();
        ensure!(valid_id(id), "Invalid local container record");
        let details = self.engine.command(&["inspect", "--type", "container", "--format",
            r#"{{.Id}} {{.State.Status}} {{index .Config.Labels "dev.creg.candidate"}} {{.HostConfig.RestartPolicy.Name}}"#,id]).await?;
        let fields: Vec<_> = details.split_whitespace().collect();
        ensure!(
            fields.len() == 4 && fields[0] == id && fields[2] == self.binding && fields[3] == "no",
            "Container identity or restart policy changed"
        );
        match fields[1] {
            "running" if running == id => Ok(Some(id.to_owned())),
            "exited" | "created" if running.is_empty() => Ok(None),
            _ => anyhow::bail!("Ambiguous or changing candidate inventory"),
        }
    }

    async fn ensure_stopped(&self) -> Result<()> {
        ensure!(
            self.current().await?.is_none(),
            "Candidate is already running"
        );
        Ok(())
    }

    async fn inspect(&self) -> Result<Snapshot> {
        let Some(id) = self.current().await? else {
            return Ok(Snapshot::idle("stopped"));
        };
        let voting = self.engine.health(&id, self.node).await?;
        ensure!(
            self.current().await?.as_ref() == Some(&id),
            "Container changed during inspection"
        );
        Ok(Snapshot {
            state: if voting { "validator" } else { "observer" },
            container_id: Some(id),
        })
    }

    async fn stop(&self, expected: Option<&str>) -> Result<Snapshot> {
        let id = self.current().await?.context("No running candidate")?;
        ensure!(
            expected.is_none_or(|value| value == id),
            "Container changed since inspection"
        );
        self.engine.command(&["stop", "--time", "30", &id]).await?;
        self.ensure_stopped().await?;
        Ok(Snapshot::idle("stopped"))
    }

    async fn launch(
        &self,
        args: &[&str],
        release: impl FnOnce() -> Result<()>,
    ) -> Result<Snapshot> {
        self.ensure_stopped().await?;
        let id = self.engine.command(args).await?;
        self.record(&id)?;
        let result = async {
            self.engine.command(&["start", &id]).await?;
            // Docker now holds the file mounts. Unlink host paths before polling.
            release()?;
            let snapshot = self.inspect().await?;
            ensure!(
                snapshot.container_id.as_ref() == Some(&id),
                "Candidate exited during startup"
            );
            Ok(snapshot)
        }
        .await;
        if result.is_err() {
            // Never use a name or a label for rollback. Retain the record, container and data.
            let warning = "Startup failed and shutdown is unconfirmed. Check the recorded container before retrying";
            self.engine
                .command(&["stop", "--time", "30", &id])
                .await
                .context(warning)?;
            self.ensure_stopped().await.context(warning)?;
        }
        result
    }
}

pub(super) async fn manage(
    cmd: &Command,
    dir: &Path,
    profile: &Profile,
    identity: &KeyFileV2,
    passfile: Option<&Path>,
) -> Result<Snapshot> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        ensure!(
            matches!(cmd, Command::Inspect(_)),
            "Signing requires a local Linux x86_64 host"
        );
        return Ok(Snapshot::idle("unsupported"));
    }
    let _guard = lock(&dir.join(PROFILE))?;
    let public = &profile.enrollment;
    let binding = identity.to_signing_key().key_id();
    // A restored copy can have a different profile path. Serialize inventory
    // and lifecycle changes for the same signing identity on this host too.
    let guard_dir = Path::new("/dev/shm").join(format!("creg-runtime-{binding}"));
    private_dir(&guard_dir)?;
    let _identity_guard = lock(&guard_dir)?;
    let runtime = Runtime {
        engine: &Docker,
        dir,
        binding: &binding,
        node: &public.node_id,
    };
    match cmd {
        Command::Start(_) => {
            runtime.ensure_stopped().await?;
            let plan = launch::prepare(dir, profile, identity, passfile, &binding)?;
            let args: Vec<_> = plan.args.iter().map(String::as_str).collect();
            runtime
                .launch(&args, || {
                    plan.staging.close().context("Cannot clear staging files")
                })
                .await
        }
        Command::Inspect(_) => runtime.inspect().await,
        Command::Stop {
            expected_container, ..
        } => runtime.stop(expected_container.as_deref()).await,
        _ => anyhow::bail!("Unknown lifecycle action"),
    }
}

pub mod admission;
pub mod buildinfo;
pub mod chain_client;
pub mod command;
pub mod http;
pub mod lifecycle;
pub mod runtime;
pub mod sse;
pub mod zones;

#[cfg(test)]
mod commands;

use ai_config::AiConfigCheckReportV1;
use chain_client::{NodeOverview, PackageEvidenceBundle, QuarantineQueueView};
use lifecycle::{LogSnapshot, RuntimeMode, RuntimeStatus, RuntimeTarget, SharedLifecycle};
use registry_view::index::CommitteeDiversityV1;
use runtime::{EnvironmentInfo, R7AdmissionRow, R7RuntimeStatus};
use sse::{SseManager, SseStatus};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use zone_ipc::ProviderProbeReportV1;
use zones::{AgentConfigRevision, AiConfigDocument, DesktopDoctorReport};

#[tauri::command]
async fn detect_environment() -> EnvironmentInfo {
    runtime::detect_environment().await
}

#[tauri::command]
async fn open_validator_onboarding(container_name: Option<String>) -> Result<(), String> {
    runtime::open_validator_onboarding(container_name.as_deref())
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn get_r7_runtime_status() -> Result<Vec<R7RuntimeStatus>, String> {
    runtime::get_r7_runtime_status()
        .await
        .map_err(|error| error.to_string())
}

fn err_text(error: anyhow::Error) -> String {
    format!("{error:#}")
}

/// Resolve and register a runtime target. Paths are accepted only here; every
/// later operation names the returned immutable target ID.
#[tauri::command]
async fn resolve_runtime_target(
    state: State<'_, SharedLifecycle>,
    mode: RuntimeMode,
    compose_file: Option<String>,
    supervisor_binary: Option<String>,
    operator_key_file: Option<String>,
) -> Result<RuntimeTarget, String> {
    let repo_root = runtime::find_repo_root();
    lifecycle::resolve_target(
        &state,
        mode,
        compose_file.as_deref(),
        supervisor_binary.as_deref(),
        operator_key_file.as_deref(),
        repo_root.as_deref(),
    )
    .await
    .map_err(err_text)
}

#[tauri::command]
async fn get_runtime_status(
    state: State<'_, SharedLifecycle>,
    target_id: String,
) -> Result<RuntimeStatus, String> {
    lifecycle::status(&state, &target_id)
        .await
        .map_err(err_text)
}

#[tauri::command]
async fn start_runtime(
    state: State<'_, SharedLifecycle>,
    target_id: String,
) -> Result<RuntimeStatus, String> {
    lifecycle::start(&state, &target_id).await.map_err(err_text)
}

/// Stop services but keep containers, networks and volumes.
#[tauri::command]
async fn stop_runtime(
    state: State<'_, SharedLifecycle>,
    target_id: String,
) -> Result<RuntimeStatus, String> {
    lifecycle::stop(&state, &target_id).await.map_err(err_text)
}

/// Remove a Compose project's containers and networks after explicit confirmation.
#[tauri::command]
async fn teardown_runtime(
    state: State<'_, SharedLifecycle>,
    target_id: String,
    confirm_project: String,
) -> Result<RuntimeStatus, String> {
    lifecycle::teardown(&state, &target_id, &confirm_project)
        .await
        .map_err(err_text)
}

#[tauri::command]
async fn get_runtime_logs(
    state: State<'_, SharedLifecycle>,
    target_id: String,
    tail: Option<usize>,
) -> Result<LogSnapshot, String> {
    lifecycle::logs(&state, &target_id, tail.unwrap_or(200))
        .await
        .map_err(err_text)
}

#[tauri::command]
async fn get_r7_logs(container_name: String, tail: Option<usize>) -> Result<LogSnapshot, String> {
    lifecycle::r7_logs(&container_name, tail.unwrap_or(200))
        .await
        .map_err(err_text)
}

#[tauri::command]
async fn run_validator_doctor(
    operator_key_file: Option<String>,
    ai_config_path: Option<String>,
) -> Result<DesktopDoctorReport, String> {
    let key = operator_key_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let ai = ai_config_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    Ok(zones::probe_all_zones(key.as_deref(), ai.as_deref()).await)
}

#[tauri::command]
fn check_ai_config(
    config_path: Option<String>,
    toml_text: Option<String>,
) -> Result<AiConfigCheckReportV1, String> {
    if let Some(raw) = toml_text {
        return zones::check_ai_config_toml_str(&raw, config_path).map_err(|e| format!("{e:#}"));
    }
    let path = config_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    zones::check_ai_config_file(path.as_deref()).map_err(|e| format!("{e:#}"))
}

/// Load the AI config with its revision; text is returned only for a file
/// that parses as `validator-ai.toml` and holds no inline secret.
#[tauri::command]
fn load_ai_config(config_path: String) -> Result<AiConfigDocument, String> {
    zones::load_ai_config_document(&PathBuf::from(config_path.trim())).map_err(err_text)
}

/// Save only over the revision that was loaded, or create a missing file
/// when `create_new` is set.
#[tauri::command]
fn save_ai_config(
    config_path: String,
    toml_text: String,
    expected_revision: Option<String>,
    create_new: bool,
) -> Result<AiConfigDocument, String> {
    zones::save_ai_config_document(
        &PathBuf::from(config_path.trim()),
        &toml_text,
        expected_revision.as_deref(),
        create_new,
    )
    .map_err(err_text)
}

#[tauri::command]
async fn get_agent_config_revision(
    operator_key_file: Option<String>,
) -> Result<AgentConfigRevision, String> {
    let key = operator_key_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    zones::running_agent_config_revision(key.as_deref())
        .await
        .map_err(err_text)
}

#[tauri::command]
async fn probe_ai_providers(
    operator_key_file: Option<String>,
    provider: Option<String>,
) -> Result<ProviderProbeReportV1, String> {
    let key = operator_key_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    zones::probe_ai_providers(key.as_deref(), provider)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn fetch_node_overview(node_url: String) -> Result<NodeOverview, String> {
    chain_client::fetch_node_overview(&node_url)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn fetch_quarantine_queue(
    node_url: String,
    indexer_url: Option<String>,
) -> Result<QuarantineQueueView, String> {
    chain_client::fetch_quarantine_queue(&node_url, indexer_url.as_deref())
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn fetch_committee_diversity(
    indexer_url: String,
    epoch: u64,
) -> Result<CommitteeDiversityV1, String> {
    chain_client::fetch_committee_diversity(&indexer_url, epoch)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn fetch_package_evidence(
    node_url: String,
    indexer_url: Option<String>,
    canonical: String,
) -> Result<PackageEvidenceBundle, String> {
    chain_client::fetch_package_evidence(&node_url, indexer_url.as_deref(), &canonical)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn get_build_info() -> buildinfo::BuildInfo {
    buildinfo::build_info(runtime::creg_cli_on_disk()).await
}

/// Redacted support snapshot: build identity, environment and the current
/// R7 health and admission views. No keys, tokens or file contents.
#[tauri::command]
async fn get_diagnostics() -> serde_json::Value {
    diagnostics_snapshot().await
}

async fn diagnostics_snapshot() -> serde_json::Value {
    let build = buildinfo::build_info(runtime::creg_cli_on_disk()).await;
    let env = runtime::detect_environment().await;
    let (health, admission) = tokio::join!(
        runtime::get_r7_runtime_status(),
        runtime::get_r7_admission()
    );
    let docker_version = command::run_bounded(
        "docker",
        ["version", "--format", "{{.Server.Version}}"],
        std::time::Duration::from_secs(5),
        4096,
    )
    .await
    .ok()
    .filter(|o| o.success)
    .map(|o| o.stdout.trim().to_string());
    serde_json::json!({
        "schema": "creg.validator-console.diagnostics.v1",
        "generated_at_unix_ms": http::now_unix_ms(),
        "build": build,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "docker_server_version": docker_version,
        "environment": {
            "docker_available": env.docker_available,
            "creg_cli_available": env.creg_cli_available,
            "compose_file_detected": env.compose_file.is_some(),
            "supervisor_detected": env.supervisor_binary.is_some(),
        },
        "r7_health": health.map_err(|e| format!("{e:#}")),
        "r7_admission": admission.map_err(|e| format!("{e:#}")),
    })
}

/// `--build-info <path>` / `--diagnostics <path>`: write JSON and exit
/// without opening a window, for install smoke checks and support.
pub fn run_headless(flag: &str, path: Option<&str>) -> i32 {
    let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
        eprintln!("{flag} needs an output path");
        return 2;
    };
    let value = tauri::async_runtime::block_on(async {
        match flag {
            "--build-info" => {
                serde_json::to_value(buildinfo::build_info(runtime::creg_cli_on_disk()).await)
                    .unwrap_or_default()
            }
            _ => diagnostics_snapshot().await,
        }
    });
    let text = serde_json::to_string_pretty(&value).unwrap_or_default() + "\n";
    match std::fs::write(path, text) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("could not write {path}: {err}");
            1
        }
    }
}

/// Publishes SSE status and events to the main window.
struct WindowSseSink(AppHandle);

impl sse::SseSink for WindowSseSink {
    fn status(&self, status: &SseStatus) {
        let _ = self.0.emit("creg://sse-state", status);
    }
    fn event(&self, event: &sse::SseEventPayload) {
        let _ = self.0.emit("creg://sse-event", event);
    }
}

#[tauri::command]
async fn start_sse_stream(
    app: AppHandle,
    sse: State<'_, SseManager>,
    stream_url: String,
) -> Result<SseStatus, String> {
    let url = chain_client::validate_http_url(&stream_url).map_err(err_text)?;
    Ok(sse.start(Arc::new(WindowSseSink(app)), url))
}

#[tauri::command]
fn stop_sse_stream(app: AppHandle, sse: State<'_, SseManager>) -> SseStatus {
    sse.stop(&WindowSseSink(app))
}

#[tauri::command]
fn get_sse_status(sse: State<'_, SseManager>) -> SseStatus {
    sse.status()
}

/// Admission for every running R7 validator, polled on its own cadence.
#[tauri::command]
async fn get_r7_admission() -> Result<Vec<R7AdmissionRow>, String> {
    runtime::get_r7_admission().await.map_err(err_text)
}

fn build_main_window(
    app: &tauri::App,
    data_dir: Option<PathBuf>,
) -> tauri::Result<tauri::WebviewWindow> {
    let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("CREG Validator Node")
        .inner_size(1280.0, 820.0)
        .min_inner_size(960.0, 640.0)
        .center()
        .visible(true)
        .focused(true);
    if let Some(dir) = data_dir {
        builder = builder.data_directory(dir);
    }
    builder.build()
}

pub fn run() {
    let runtime_state: SharedLifecycle = SharedLifecycle::default();
    let sse_handle = SseManager::default();
    let result = tauri::Builder::default()
        .setup(|app| {
            let window = match build_main_window(app, None) {
                Ok(window) => window,
                Err(primary_err) => {
                    let base_dir = app
                        .path()
                        .app_local_data_dir()
                        .unwrap_or_else(|_| std::env::temp_dir().join("dev.cregnet.validator-desktop"));
                    let fallback_dir = base_dir.join(format!("EBWebView-{}", std::process::id()));
                    let _ = std::fs::create_dir_all(&fallback_dir);
                    tracing::warn!(
                        error = %primary_err,
                        fallback = %fallback_dir.display(),
                        "Primary WebView2 window creation failed; retrying with isolated data directory"
                    );
                    eprintln!(
                        "Primary WebView2 window creation failed ({primary_err}); retrying with {}",
                        fallback_dir.display()
                    );
                    build_main_window(app, Some(fallback_dir))?
                }
            };
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                let handle_inner = handle.clone();
                let _ = handle.run_on_main_thread(move || {
                    if let Some(w) = handle_inner.get_webview_window("main") {
                        let _ = w.unminimize();
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                });
            });
            Ok(())
        })
        .manage(runtime_state)
        .manage(sse_handle)
        .invoke_handler(tauri::generate_handler![
            detect_environment,
            open_validator_onboarding,
            get_r7_runtime_status,
            resolve_runtime_target,
            get_runtime_status,
            start_runtime,
            stop_runtime,
            teardown_runtime,
            get_runtime_logs,
            get_r7_logs,
            run_validator_doctor,
            check_ai_config,
            load_ai_config,
            save_ai_config,
            get_agent_config_revision,
            probe_ai_providers,
            fetch_node_overview,
            fetch_quarantine_queue,
            fetch_committee_diversity,
            fetch_package_evidence,
            start_sse_stream,
            stop_sse_stream,
            get_sse_status,
            get_r7_admission,
            get_build_info,
            get_diagnostics,
        ])
        .run(tauri::generate_context!());
    if let Err(err) = result {
        eprintln!("error while running CREG Validator Console: {err}");
        if let Some(local_data) = dirs::data_local_dir() {
            let log_dir = local_data.join("dev.cregnet.validator-desktop");
            let _ = std::fs::create_dir_all(&log_dir);
            let _ = std::fs::write(
                log_dir.join("startup-error.log"),
                format!(
                    "[{}] error while running CREG Validator Console: {err}\n",
                    chrono::Utc::now().to_rfc3339()
                ),
            );
        }
    }
}

#[cfg(test)]
mod command_surface_tests {
    use super::commands::COMMANDS;
    use std::collections::BTreeSet;

    fn granted_permissions() -> BTreeSet<String> {
        let caps: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json"))
                .expect("valid capability JSON");
        caps["permissions"]
            .as_array()
            .expect("permissions array")
            .iter()
            .filter_map(|value| value.as_str())
            .filter(|permission| permission.starts_with("allow-"))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn capability_grants_exactly_the_registered_commands() {
        let expected: BTreeSet<String> = COMMANDS
            .iter()
            .map(|command| format!("allow-{}", command.replace('_', "-")))
            .collect();
        assert_eq!(granted_permissions(), expected);
    }

    #[test]
    fn command_list_matches_generate_handler() {
        let source = include_str!("lib.rs");
        let marker = "generate_handler![";
        let start = source.find(marker).expect("generate_handler! present");
        let tail = &source[start + marker.len()..];
        let end = tail.find(']').expect("handler list closes");
        let registered: BTreeSet<String> = tail[..end]
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        let expected: BTreeSet<String> = COMMANDS.iter().map(|name| (*name).to_string()).collect();
        assert_eq!(registered, expected);
    }
}

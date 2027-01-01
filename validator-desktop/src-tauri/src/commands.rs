// The single source of truth for the Tauri command surface (WP-6.1, finding C-7).
//
// `build.rs` includes this file verbatim so tauri-build autogenerates the
// `allow-<command>` / `deny-<command>` permissions, `capabilities/default.json`
// grants exactly the `allow-*` ones for window `main`, and the tests in
// `lib.rs` assert that the grants, this list and `generate_handler!` agree.
//
// Add a command here, to `generate_handler!` and to the capability file in the
// same change.

pub const COMMANDS: &[&str] = &[
    "candidate_profile",
    "detect_environment",
    "open_validator_onboarding",
    "get_r7_runtime_status",
    "resolve_runtime_target",
    "get_runtime_status",
    "start_runtime",
    "stop_runtime",
    "teardown_runtime",
    "get_runtime_logs",
    "get_r7_logs",
    "run_validator_doctor",
    "check_ai_config",
    "load_ai_config",
    "save_ai_config",
    "get_agent_config_revision",
    "probe_ai_providers",
    "fetch_node_overview",
    "fetch_quarantine_queue",
    "fetch_committee_diversity",
    "fetch_package_evidence",
    "start_sse_stream",
    "stop_sse_stream",
    "get_sse_status",
    "get_r7_admission",
    "get_build_info",
    "get_diagnostics",
    "export_logs",
    "create_support_bundle",
];

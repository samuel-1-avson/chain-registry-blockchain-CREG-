import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type RuntimeMode = "docker_compose" | "local_supervisor";

export type EnvironmentInfo = {
  repo_root: string | null;
  compose_file: string | null;
  docker_available: boolean;
  supervisor_binary: string | null;
  creg_cli_available: boolean;
  default_operator_key_file: string;
  default_ai_config_path: string;
};

export type TargetSpec =
  | {
      kind: "compose_project";
      compose_file: string;
      project: string;
      docker_context: string;
      services: string[];
    }
  | {
      kind: "native_supervisor";
      binary: string;
      working_dir: string | null;
      operator_key_file: string;
      status_file: string;
    };

/** A resolved runtime with an immutable ID; every operation names this ID. */
export type RuntimeTarget = {
  id: string;
  mode: RuntimeMode;
  label: string;
  spec: TargetSpec;
  start_blockers: string[];
  resolved_at_unix_ms: number;
};

export type RuntimePhase =
  | "stopped"
  | "starting"
  | "partial"
  | "running"
  | "stopping"
  | "exited"
  | "unknown";

export type ServiceStatus = {
  name: string;
  state: string;
  health: string | null;
  detail: string;
  ready: boolean;
  expected: boolean;
};

export type RuntimeStatus = {
  target_id: string;
  mode: RuntimeMode;
  phase: RuntimePhase;
  ownership: "docker" | "console" | "supervisor" | "none";
  expected_services: number;
  ready_services: number;
  services: ServiceStatus[];
  pid: number | null;
  started_at_unix_ms: number | null;
  observed_at_unix_ms: number;
  operation: { id: number; kind: string; started_at_unix_ms: number } | null;
  last_error: string | null;
  notes: string[];
};

export type LogSnapshot = {
  target_id: string;
  source: string;
  lines: string[];
  truncated: boolean;
  observed_at_unix_ms: number;
  instance_started_at_unix_ms: number | null;
};

export type AdmissionSource = "local_node" | "public_observer";

export type SepoliaTx = {
  hash: string;
  status: string;
  confirmed_block: number | null;
};

export type ApplicantSnapshot = {
  key: {
    chain_id: string | null;
    node_id: string;
    ed25519_pubkey: string;
    wallet: string;
  };
  stage: string;
  stage_reason: string;
  certified_member: boolean;
  registration_conflict: boolean;
  l1_approvals_collected: number;
  l1_approvals_required: number;
  transition_approvals_collected: number;
  transition_approvals_required: number;
  l1_state: string;
  sepolia_tx: SepoliaTx | null;
  voting_activation_height: number | null;
  first_finalized_vote_height: number | null;
};

export type ObservationOutcome =
  | {
      kind: "applicant";
      applicant: ApplicantSnapshot;
      other_matches: number;
      /** The record carries the validator's key but not its known wallet. */
      wallet_mismatch: { expected: string; registered: string } | null;
    }
  | { kind: "no_application" }
  | { kind: "identity_mismatch"; candidates: number }
  | { kind: "ambiguous"; candidates: number }
  | { kind: "unsupported"; http_status: number }
  | { kind: "wrong_network"; reported_chain_id: string }
  | { kind: "unavailable"; reason: string }
  | { kind: "not_queried"; reason: string };

export type AdmissionObservation = {
  source: AdmissionSource;
  endpoint: string;
  observed_at_unix_ms: number;
  chain_id: string | null;
  tip_height: number | null;
  finalized_height: number | null;
  outcome: ObservationOutcome;
};

export type AdmissionState =
  | "applicant"
  | "no_application"
  | "unsupported"
  | "unavailable"
  | "conflict";

export type R7AdmissionView = {
  target: {
    chain_id: string;
    node_id: string;
    ed25519_pubkey: string | null;
    wallet: string | null;
  };
  state: AdmissionState;
  selected_source: AdmissionSource | null;
  selected_observed_at_unix_ms: number | null;
  selected: ApplicantSnapshot | null;
  corroborating_tx: {
    source: AdmissionSource;
    observed_at_unix_ms: number;
    tx: SepoliaTx;
  } | null;
  conflicts: string[];
  notes: string[];
  signer_setup: { is_validator: boolean; configured: boolean; issues: string[] } | null;
  observations: AdmissionObservation[];
};

export type R7RuntimeStatus = {
  container_name: string;
  node_id: string;
  container_state: string;
  label_pubkey: string | null;
  http_url: string | null;
  observed_at_unix_ms: number;
  health_error: string | null;
  health: {
    is_validator: boolean;
    chain_healthy: boolean;
    chain_lag_blocks: number;
    tip_height: number;
    finalized_height: number;
    peer_count: number;
    sepolia_sync_state: string;
  } | null;
};

export type R7CertifiedIdentity = {
  node_id: string;
  evm_address: string;
  ed25519_pubkey: string;
};

/** Admission for one running validator, fetched on its own cadence. */
export type R7AdmissionRow = {
  container_name: string;
  node_id: string;
  certified_identity: R7CertifiedIdentity | null;
  admission: R7AdmissionView | null;
  error: string | null;
  observed_at_unix_ms: number;
};

export type SseState = "idle" | "connecting" | "connected" | "live" | "retrying" | "failed";

export type SseStatus = {
  state: SseState;
  endpoint: string | null;
  generation: number;
  attempt: number;
  retry_in_ms: number | null;
  message: string | null;
  last_event_id: string | null;
  events_received: number;
  duplicates_dropped: number;
};

export type SseEventPayload = {
  endpoint: string;
  generation: number;
  key: string;
  envelope: SseEnvelopeV2;
};

export type ZoneCapabilitiesV1 =
  | {
      kind: "gateway";
      public_listen: string;
      admin_listen: string;
      ipc_listen: string;
      rate_limit_max: number;
      rate_limit_window_secs: number;
      admin_token_configured: boolean;
      consensus_ipc_reachable: boolean;
    }
  | {
      kind: "consensus";
      node_id: string;
      chain_id: string;
      tip_height: number;
      hybrid_active: boolean;
      signing_backend: string;
      active_validators: number;
    }
  | {
      kind: "sandbox";
      selected_engine: string;
      available_engines: string[];
      fallback_active: boolean;
      rootfs_configured: boolean;
      max_timeout_secs: number;
    }
  | {
      kind: "agent_runner";
      ai_mode: string;
      configured_providers: string[];
      distinct_model_families: number;
      diversity_warning: string | null;
      daily_budget_usd: number;
      spent_today_usd: number;
      ipfs_configured: boolean;
      sandbox_ipc_configured: boolean;
      /** SHA-256 of the validator-ai.toml bytes the running agent loaded. */
      config_sha256?: string | null;
      config_path?: string | null;
    };

export type ZoneCapabilityReportV1 = {
  schema_version: number;
  zone: string;
  status: string;
  capabilities: ZoneCapabilitiesV1;
};

export type ZoneProbeStatus = {
  zone: string;
  endpoint: string;
  reachable: boolean;
  healthy: boolean;
  status: string | null;
  capabilities: ZoneCapabilityReportV1 | null;
  error: string | null;
};

export type AiProviderCheckV1 = {
  name: string;
  kind: string;
  model: string;
  model_family: string;
  base_url: string;
  endpoint_class: string | null;
  url_ok: boolean;
  secret_scheme: string | null;
  secret_ok: boolean;
  issues: string[];
};

export type AiConfigCheckReportV1 = {
  schema_version: number;
  config_path: string | null;
  mode: string;
  ok: boolean;
  distinct_model_families: number;
  diversity_advisory: string | null;
  providers: AiProviderCheckV1[];
  errors: string[];
  warnings: string[];
};

/** An AI config file with the revision a later save must match. */
export type AiConfigDocument = {
  path: string;
  exists: boolean;
  text: string | null;
  revision: string | null;
  size_bytes: number | null;
  modified_unix_ms: number | null;
  report: AiConfigCheckReportV1 | null;
};

export type AgentConfigRevision = {
  config_sha256: string | null;
  config_path: string | null;
  reported: boolean;
};

export type DesktopDoctorReport = {
  schema_version: number;
  ok: boolean;
  operator_key_file: string | null;
  zones: ZoneProbeStatus[];
  ai_config: AiConfigCheckReportV1 | null;
  errors: string[];
  warnings: string[];
};

export type ProviderProbeReportV1 = {
  schema_version: number;
  ok: boolean;
  providers: Array<{
    provider: string;
    kind: string;
    model: string;
    model_family: string;
    endpoint_class: string;
    ok: boolean;
    latency_ms: number;
    valid_tool_json: boolean;
    error: string | null;
  }>;
};

export type NodeOverview = {
  ok: boolean;
  chain_id: string | null;
  tip_height: number | null;
  finalized_height: number | null;
  active_validators: number | null;
  package_count: number | null;
  status_text: string;
};

export type CommitteeSummaryV1 = {
  effective_size: number;
  approvals: number;
  quarantine_reviews: number;
  rejections: number;
  abstentions: number;
  model_families: Record<string, number>;
  hybrid_signers: number;
  classical_signers: number;
};

export type QuarantineQueueEntry = {
  canonical: string;
  content_hash: string;
  reason_code: string;
  opened_height: number;
  opened_at_unix: number;
  expires_at_unix: number;
  committee: CommitteeSummaryV1;
};

/** A quarantine queue with its source and clock provenance. */
export type QuarantineQueueView = {
  source: "indexer" | "node";
  endpoint: string;
  observed_at_unix_ms: number;
  /** Server clock supplied with the queue; null means no authoritative clock. */
  authoritative_time_unix: number | null;
  clock_source: string | null;
  tip_height: number | null;
  truncated: boolean;
  entries: QuarantineQueueEntry[];
  warnings: string[];
};

export type CommitteeDiversityV1 = {
  epoch: number;
  validator_set_hash: string;
  observations: number;
  approvals: number;
  quarantine_reviews: number;
  rejections: number;
  abstentions: number;
  hybrid_signers: number;
  classical_signers: number;
  model_families: Array<{ model_family: string; votes: number }>;
  model_families_truncated: boolean;
};

export type PackageEvidenceBundle = {
  canonical: string;
  status_v4: {
    schema: string;
    canonical: string;
    content_hash: string;
    quorum: string;
    status: {
      state: string;
      height?: number;
      expires_at_unix?: number;
      reason_code?: string;
      authority?: string;
      reason?: string;
      witness_digest?: string;
      certificate_digest?: string;
      committee?: CommitteeSummaryV1;
    };
    committee?: CommitteeSummaryV1;
    witness_digests: string[];
  } | null;
  witnesses: {
    schema: string;
    canonical: string;
    witnesses: Array<{
      digest: string;
      prover_id: string;
      prover_key_id: string;
      hybrid: boolean;
      env_overrides: Array<[string, string]>;
      clock_offset_secs: number;
      entry_function: string | null;
      args: string[];
      violations: Array<{ code: string | null; title: string; unknown: string | null }>;
      graph_canonical_digest: string;
      verification: { kind: string; height?: number };
    }>;
  } | null;
  history: {
    canonical: string;
    entries: Array<{
      height: number;
      tx_index: number;
      source_tx_type: string;
      status: string | null;
      reason_code: string | null;
      reason: string | null;
      revocation_authority: string | null;
      witness_digest: string | null;
      certificate_digest: string | null;
    }>;
  } | null;
  warnings: string[];
};

export type SseEnvelopeV2 = {
  id: string;
  kind: string;
  height: number;
  tx_index: number;
  canonical?: string | null;
  data: unknown;
};

export type BuildInfo = {
  app_version: string;
  release_version: string | null;
  git_revision: string;
  git_dirty: string;
  rustc_version: string;
  target: string;
  profile: string;
  executable: string | null;
  cli: {
    path: string | null;
    version: string | null;
    bundled: boolean;
    matches_app: boolean | null;
    error: string | null;
  };
};

export type ExportResult = {
  path: string;
  bytes: number;
  generated_at_unix_ms: number;
};

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export type CandidateAction = "inspect" | "export" | "start" | "stop";

export const desktopApi = {
  candidateProfile: (action: CandidateAction, profile: string, passphraseFile: string, expectedContainer?: string) =>
    invoke<import("../model/candidate").Candidate>("candidate_profile", {
      action, profile, passphraseFile, expectedContainer: expectedContainer ?? null,
    }),
  detectEnvironment: () => invoke<EnvironmentInfo>("detect_environment"),
  getBuildInfo: () => invoke<BuildInfo>("get_build_info"),
  getDiagnostics: () => invoke<unknown>("get_diagnostics"),
  exportLogs: (kind: "runtime" | "r7", id: string, tail = 500) =>
    invoke<ExportResult>("export_logs", { kind, id, tail }),
  createSupportBundle: () => invoke<ExportResult>("create_support_bundle"),
  openValidatorOnboarding: (containerName?: string) =>
    invoke<string | null>("open_validator_onboarding", { containerName }),
  getR7RuntimeStatus: () => invoke<R7RuntimeStatus[]>("get_r7_runtime_status"),
  getR7Admission: () => invoke<R7AdmissionRow[]>("get_r7_admission"),
  resolveRuntimeTarget: (args: {
    mode: RuntimeMode;
    composeFile?: string;
    supervisorBinary?: string;
    operatorKeyFile?: string;
  }) => invoke<RuntimeTarget>("resolve_runtime_target", args),
  getRuntimeStatus: (targetId: string) =>
    invoke<RuntimeStatus>("get_runtime_status", { targetId }),
  startRuntime: (targetId: string) => invoke<RuntimeStatus>("start_runtime", { targetId }),
  stopRuntime: (targetId: string) => invoke<RuntimeStatus>("stop_runtime", { targetId }),
  teardownRuntime: (targetId: string, confirmProject: string) =>
    invoke<RuntimeStatus>("teardown_runtime", { targetId, confirmProject }),
  getRuntimeLogs: (targetId: string, tail = 200) =>
    invoke<LogSnapshot>("get_runtime_logs", { targetId, tail }),
  getR7Logs: (containerName: string, tail = 200) =>
    invoke<LogSnapshot>("get_r7_logs", { containerName, tail }),
  runValidatorDoctor: (operatorKeyFile?: string, aiConfigPath?: string) =>
    invoke<DesktopDoctorReport>("run_validator_doctor", {
      operatorKeyFile,
      aiConfigPath,
    }),
  checkAiConfig: (configPath?: string, tomlText?: string) =>
    invoke<AiConfigCheckReportV1>("check_ai_config", { configPath, tomlText }),
  loadAiConfig: (configPath: string) =>
    invoke<AiConfigDocument>("load_ai_config", { configPath }),
  saveAiConfig: (
    configPath: string,
    tomlText: string,
    expectedRevision: string | null,
    createNew: boolean,
  ) =>
    invoke<AiConfigDocument>("save_ai_config", {
      configPath,
      tomlText,
      expectedRevision,
      createNew,
    }),
  getAgentConfigRevision: (operatorKeyFile?: string) =>
    invoke<AgentConfigRevision>("get_agent_config_revision", { operatorKeyFile }),
  probeAiProviders: (operatorKeyFile?: string, provider?: string) =>
    invoke<ProviderProbeReportV1>("probe_ai_providers", {
      operatorKeyFile,
      provider,
    }),
  fetchNodeOverview: (nodeUrl: string) =>
    invoke<NodeOverview>("fetch_node_overview", { nodeUrl }),
  fetchQuarantineQueue: (nodeUrl: string, indexerUrl?: string) =>
    invoke<QuarantineQueueView>("fetch_quarantine_queue", {
      nodeUrl,
      indexerUrl,
    }),
  fetchCommitteeDiversity: (indexerUrl: string, epoch: number) =>
    invoke<CommitteeDiversityV1>("fetch_committee_diversity", {
      indexerUrl,
      epoch,
    }),
  fetchPackageEvidence: (
    nodeUrl: string,
    indexerUrl: string | undefined,
    canonical: string,
  ) =>
    invoke<PackageEvidenceBundle>("fetch_package_evidence", {
      nodeUrl,
      indexerUrl,
      canonical,
    }),
  startSseStream: (streamUrl: string) =>
    invoke<SseStatus>("start_sse_stream", { streamUrl }),
  stopSseStream: () => invoke<SseStatus>("stop_sse_stream"),
  getSseStatus: () => invoke<SseStatus>("get_sse_status"),
  onSseEvent: (cb: (event: SseEventPayload) => void): Promise<UnlistenFn> =>
    listen<SseEventPayload>("creg://sse-event", (e) => cb(e.payload)),
  onSseState: (cb: (status: SseStatus) => void): Promise<UnlistenFn> =>
    listen<SseStatus>("creg://sse-state", (e) => cb(e.payload)),
};

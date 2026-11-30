// AI config editor state (audit finding 5). Kept in the app shell so a draft
// survives tab changes, and pure so the transitions are tested directly.
import type { AiConfigDocument } from "../api/tauri.ts";

export const STARTER_AI_TOML = `[agent]
mode = "triage_only"
shadow_mode = true

[providers.local_ollama]
kind = "ollama"
model = "qwen2.5:7b"
base_url = "http://127.0.0.1:11434"

[routing]
tier_fast = "local_ollama"
`;

export type LoadedBase = {
  path: string;
  exists: boolean;
  revision: string | null;
  text: string;
};

export type AiEditorState = {
  /** Snapshot the draft is based on; null until a file is loaded. */
  base: LoadedBase | null;
  draft: string;
  /** The operator chose to create the (missing) file at `base.path`. */
  creatingNew: boolean;
};

export const initialAiEditor: AiEditorState = { base: null, draft: "", creatingNew: false };

export function isDirty(s: AiEditorState): boolean {
  if (!s.base) return s.draft.length > 0;
  return s.draft !== s.base.text;
}

export type SaveGate = { ok: boolean; reason: string | null };

/** Save is allowed only for the loaded path, after a load, with changes. */
export function saveGate(s: AiEditorState, pathInput: string): SaveGate {
  if (!s.base) return { ok: false, reason: "Load the file first so an existing configuration is never replaced unseen." };
  if (pathInput.trim() !== s.base.path) {
    return { ok: false, reason: "The path changed. Load the file at the new path before saving." };
  }
  if (!s.base.exists && !s.creatingNew) {
    return { ok: false, reason: "No file exists at this path. Choose Create new file to write one." };
  }
  if (!isDirty(s) && s.base.exists) return { ok: false, reason: "No unsaved changes." };
  return { ok: true, reason: null };
}

export function applyLoaded(_s: AiEditorState, doc: AiConfigDocument): AiEditorState {
  const text = doc.text ?? "";
  return {
    base: { path: doc.path, exists: doc.exists, revision: doc.revision, text },
    draft: text,
    creatingNew: false,
  };
}

/** Start a new file from the template; only valid when the loaded path has no file. */
export function startNewFile(s: AiEditorState): AiEditorState {
  if (!s.base || s.base.exists) return s;
  return { ...s, creatingNew: true, draft: s.draft || STARTER_AI_TOML };
}

export function editDraft(s: AiEditorState, text: string): AiEditorState {
  return { ...s, draft: text };
}

export function applySaved(s: AiEditorState, doc: AiConfigDocument): AiEditorState {
  return applyLoaded(s, doc);
}

/** Arguments for the save command derived from the editor state. */
export function saveRequest(s: AiEditorState): { expectedRevision: string | null; createNew: boolean } | null {
  if (!s.base) return null;
  return s.base.exists
    ? { expectedRevision: s.base.revision, createNew: false }
    : { expectedRevision: null, createNew: s.creatingNew };
}

export const CONFLICT_PREFIX = "conflict: ";

export function isConflictError(message: string): boolean {
  return message.includes(CONFLICT_PREFIX);
}

export type RevisionComparison =
  | { kind: "matches"; revision: string }
  | { kind: "differs"; running: string; saved: string }
  | { kind: "other_file"; runningPath: string; editorPath: string; sameContent: boolean }
  | { kind: "env_config" }
  | { kind: "not_reported" }
  | { kind: "unknown"; reason: string };

/** Compare the revision the running agent loaded with the file on disk. */
export function compareAgentRevision(
  agent: { config_sha256: string | null; config_path: string | null; reported: boolean } | null,
  agentError: string | null,
  base: LoadedBase | null,
): RevisionComparison {
  if (agentError) return { kind: "unknown", reason: agentError };
  if (!agent) return { kind: "unknown", reason: "Not checked yet" };
  if (!agent.reported) return { kind: "not_reported" };
  if (!agent.config_sha256) return { kind: "env_config" };
  if (!base?.revision) return { kind: "unknown", reason: "Load the file to compare" };
  if (agent.config_path && normalizePath(agent.config_path) !== normalizePath(base.path)) {
    return {
      kind: "other_file",
      runningPath: agent.config_path,
      editorPath: base.path,
      sameContent: agent.config_sha256 === base.revision,
    };
  }
  return agent.config_sha256 === base.revision
    ? { kind: "matches", revision: base.revision }
    : { kind: "differs", running: agent.config_sha256, saved: base.revision };
}

function normalizePath(p: string): string {
  return p.replaceAll("\\", "/").toLowerCase();
}

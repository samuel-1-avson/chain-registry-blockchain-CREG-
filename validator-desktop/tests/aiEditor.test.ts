import { test } from "node:test";
import assert from "node:assert/strict";
import type { AiConfigDocument } from "../src/api/tauri.ts";
import {
  STARTER_AI_TOML,
  applyLoaded,
  compareAgentRevision,
  editDraft,
  initialAiEditor,
  isConflictError,
  isDirty,
  saveGate,
  saveRequest,
  startNewFile,
} from "../src/model/aiEditor.ts";

const PATH = "C:\\Users\\op\\.creg\\validator-ai.toml";

function doc(overrides: Partial<AiConfigDocument> = {}): AiConfigDocument {
  return {
    path: PATH,
    exists: true,
    text: "[agent]\nmode = \"off\"\n",
    revision: "a".repeat(64),
    size_bytes: 20,
    modified_unix_ms: 1,
    report: null,
    ...overrides,
  };
}

test("a fresh editor cannot save and holds no starter sample", () => {
  assert.equal(initialAiEditor.draft, "");
  const gate = saveGate(initialAiEditor, PATH);
  assert.equal(gate.ok, false);
  assert.match(gate.reason!, /Load the file first/);
  assert.equal(saveRequest(initialAiEditor), null);
});

test("an existing file saves only with changes and its loaded revision", () => {
  let s = applyLoaded(initialAiEditor, doc());
  assert.equal(isDirty(s), false);
  assert.equal(saveGate(s, PATH).ok, false, "no changes yet");
  s = editDraft(s, "[agent]\nmode = \"triage_only\"\n");
  assert.equal(isDirty(s), true);
  assert.equal(saveGate(s, PATH).ok, true);
  assert.deepEqual(saveRequest(s), { expectedRevision: "a".repeat(64), createNew: false });
  // Starting a new file is not possible over an existing one.
  assert.equal(startNewFile(s), s);
});

test("changing the path requires loading the new path first", () => {
  const s = editDraft(applyLoaded(initialAiEditor, doc()), "changed");
  const gate = saveGate(s, "D:\\other\\validator-ai.toml");
  assert.equal(gate.ok, false);
  assert.match(gate.reason!, /path changed/);
});

test("a missing file is created only after choosing Create new file", () => {
  let s = applyLoaded(initialAiEditor, doc({ exists: false, text: null, revision: null }));
  assert.equal(saveGate(s, PATH).ok, false);
  s = startNewFile(s);
  assert.equal(s.creatingNew, true);
  assert.equal(s.draft, STARTER_AI_TOML);
  assert.equal(saveGate(s, PATH).ok, true);
  assert.deepEqual(saveRequest(s), { expectedRevision: null, createNew: true });
});

test("the draft is plain state, so it survives the view unmounting", () => {
  const edited = editDraft(applyLoaded(initialAiEditor, doc()), "kept");
  // Re-rendering the view with the same state keeps the edits.
  assert.equal(edited.draft, "kept");
  assert.equal(isDirty(edited), true);
});

test("save conflicts are recognized", () => {
  assert.equal(isConflictError("conflict: 'x' changed on disk after it was loaded"), true);
  assert.equal(isConflictError("refusing to write invalid AI config"), false);
});

test("the running agent's revision is compared with the loaded file", () => {
  const base = applyLoaded(initialAiEditor, doc()).base;
  const same = { config_sha256: "a".repeat(64), config_path: PATH.replaceAll("\\", "/"), reported: true };
  assert.equal(compareAgentRevision(same, null, base).kind, "matches");
  const older = { ...same, config_sha256: "b".repeat(64) };
  assert.equal(compareAgentRevision(older, null, base).kind, "differs");
  const container = { ...same, config_path: "/etc/creg/validator-ai.toml" };
  const other = compareAgentRevision(container, null, base);
  assert.equal(other.kind, "other_file");
  assert.equal(other.kind === "other_file" && other.sameContent, true);
  assert.equal(
    compareAgentRevision({ config_sha256: null, config_path: null, reported: false }, null, base).kind,
    "not_reported",
  );
  assert.equal(compareAgentRevision(null, "agent unreachable", base).kind, "unknown");
});

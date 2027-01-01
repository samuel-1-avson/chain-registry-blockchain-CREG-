import { useState } from "react";
import { desktopApi, isTauriRuntime, type CandidateAction } from "../api/tauri";
import { candidateView } from "../model/candidate";

const lastProfile = "creg.candidate.profile";

export function CandidatePanel() {
  const [profile, setProfile] = useState(() => localStorage.getItem(lastProfile) ?? "");
  const [file, setFile] = useState("");
  const [view, setView] = useState<ReturnType<typeof candidateView>>();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  const disabled = pending || !isTauriRuntime() || !profile || !file;
  function reset() {
    setView(undefined);
    setMessage("");
  }
  async function run(action: CandidateAction) {
    if (disabled) return;
    setPending(true);
    setMessage("Verifying the local profile…");
    try {
      const result = await desktopApi.candidateProfile(
        action, profile, file, action === "stop" ? view?.runtime.container_id : undefined,
      );
      if (action === "export") {
        setMessage("Public enrollment saved to Downloads. Review it before sharing.");
      } else {
        setView(candidateView(profile, result));
        localStorage.setItem(lastProfile, profile);
        setMessage("Profile verified. Choose Manage to refresh the runtime status.");
      }
    } catch (error) {
      setView(undefined);
      const code = typeof error === "string" ? error.match(/exit code [0-9]+/)?.[0] : undefined;
      setMessage(`Candidate action failed${code ? " (" + code + ")" : ""}. Check the bundled CLI, profile and host. Inspect again before retrying.`);
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="card panel-stack" aria-busy={pending}>
      <h2>R9.1 candidate profile</h2>
      <p>Use a local profile created by <code>creg validator candidate init</code>. Only the verified profile name is remembered.</p>
      <label>Profile name
        <input autoComplete="off" disabled={pending} maxLength={128} value={profile}
          onChange={e => { reset(); setProfile(e.target.value); }} />
      </label>
      <label>Absolute path to the passphrase file
        <input autoComplete="off" spellCheck={false} disabled={pending} value={file}
          placeholder="File path only. Never paste a passphrase."
          onChange={e => { reset(); setFile(e.target.value); }} />
      </label>
      <div className="toolbar">
        <button type="button" className="btn" disabled={disabled} onClick={() => void run("inspect")}>Manage</button>
        {view && <button type="button" className="btn" disabled={disabled} onClick={() => void run("export")}>Export public enrollment</button>}
      </div>
      <p role="status">{message}</p>
      {view && <>
        <dl style={{ overflowWrap: "anywhere" }}>
          <dt>Node ID</dt><dd>{view.node_id}</dd>
          <dt>Network</dt><dd>{view.chain_id}</dd>
          <dt>Genesis commitment</dt><dd>{view.genesis_commitment}</dd>
          <dt>Wallet address</dt><dd>{view.eth_address}</dd>
          <dt>Ed25519 fingerprint (SHA-256)</dt><dd>{view.ed25519_sha256}</dd>
          <dt>ML-DSA-44 fingerprint (SHA-256)</dt><dd>{view.ml_dsa_44_sha256}</dd>
          <dt>Local runtime</dt><dd>{view.runtime.state}</dd>
          {view.runtime.container_id && <><dt>Container ID</dt><dd>{view.runtime.container_id}</dd></>}
        </dl>
        {view.runtime.state === "unsupported"
          ? <p>Management only on this platform. Starting or stopping a candidate requires a local Linux x86_64 host.</p>
          : <p>Start launches an observer with the existing admission checks enabled. A local role alone cannot confirm a finalized vote. Coordinate any stop with the operators.</p>}
        <div className="toolbar">
          {view.canStart && <button type="button" className="btn btn-primary" disabled={disabled} onClick={() => void run("start")}>Start observer</button>}
          {view.canStop && <button type="button" className="btn" disabled={disabled} onClick={() => void run("stop")}>Stop this container</button>}
        </div>
      </>}
    </section>
  );
}

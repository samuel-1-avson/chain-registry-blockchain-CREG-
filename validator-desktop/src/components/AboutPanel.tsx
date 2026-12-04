import { useEffect, useState } from "react";
import { desktopApi, isTauriRuntime, type BuildInfo } from "../api/tauri";

/** Which build this is and which CLI it drives (audit finding 1). */
export function AboutPanel() {
  const [info, setInfo] = useState<BuildInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [diagnostics, setDiagnostics] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<string | null>(null);
  const [bundleState, setBundleState] = useState<string | null>(null);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    desktopApi.getBuildInfo().then(setInfo).catch((e) => setError(String(e)));
  }, []);

  const collect = async () => {
    setCopyState(null);
    try {
      const snapshot = await desktopApi.getDiagnostics();
      const text = JSON.stringify(snapshot, null, 2);
      setDiagnostics(text);
      try {
        await navigator.clipboard.writeText(text);
        setCopyState("Copied to the clipboard.");
      } catch {
        setCopyState("Select the text below to copy it.");
      }
    } catch (e) {
      setCopyState(String(e));
    }
  };

  const cliTone = info?.cli.matches_app === false || info?.cli.error ? "text-warn" : "";

  const createBundle = async () => {
    setBundleState(null);
    try {
      const result = await desktopApi.createSupportBundle();
      setBundleState(`Support bundle saved to ${result.path}`);
    } catch (error) {
      setBundleState(String(error));
    }
  };
  return (
    <section className="card panel-stack" aria-labelledby="about-heading">
      <h2 id="about-heading">About this console</h2>
      {error && <div className="alert alert-warn">{error}</div>}
      {info && (
        <dl className="kv-list">
          <dt>Release</dt>
          <dd>{info.release_version ?? `local build (package ${info.app_version})`}</dd>
          <dt>Source revision</dt>
          <dd className="mono">
            {info.git_revision}
            {info.git_dirty === "true" && <span className="text-warn"> (uncommitted changes)</span>}
          </dd>
          <dt>Toolchain</dt>
          <dd className="mono">{info.rustc_version} · {info.target} · {info.profile}</dd>
          <dt>CREG CLI</dt>
          <dd className={cliTone}>
            {info.cli.version ? `creg ${info.cli.version}` : "not found"}
            {info.cli.bundled ? " (bundled)" : info.cli.path ? " (from PATH or a build directory)" : ""}
            {info.cli.matches_app === true && " · matches this release"}
            {info.cli.matches_app === false && " · does not match this release"}
            {info.cli.error && <div className="small">{info.cli.error}</div>}
            {info.cli.path && <div className="small muted mono">{info.cli.path}</div>}
          </dd>
        </dl>
      )}
      <div className="toolbar">
        <button type="button" className="btn" disabled={!isTauriRuntime()} onClick={collect}>
          Copy diagnostics
        </button>
        <button type="button" className="btn" disabled={!isTauriRuntime()} onClick={() => void createBundle()}>
          Create support bundle
        </button>
        {copyState && <span className="small" role="status">{copyState}</span>}
        {bundleState && <span className="small" role="status">{bundleState}</span>}
      </div>
      <p className="small muted">
        Diagnostics include build, CLI and Docker versions and the current R7 health and admission views. They contain no keys, tokens or configuration file contents. A support bundle adds the recent application log and is written to the console's app-data <code>exports/</code> folder.
      </p>
      {diagnostics && (
        <pre className="log-box mono" tabIndex={0} aria-label="Diagnostics JSON">{diagnostics}</pre>
      )}
    </section>
  );
}

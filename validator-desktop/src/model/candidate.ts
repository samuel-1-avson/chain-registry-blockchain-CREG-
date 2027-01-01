type Runtime = {
  state: "stopped" | "unsupported" | "validator" | "observer";
  container_id?: string;
};

export type Candidate = {
  profile_id: string;
  node_id: string;
  identity_verified: boolean;
  chain_id: string;
  genesis_commitment: string;
  eth_address: string;
  ed25519_sha256: string;
  ml_dsa_44_sha256: string;
  runtime: Runtime | null;
};

const digest = (value: unknown) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);

export function candidateView(profile: string, raw: Candidate) {
  if (raw.profile_id !== profile || raw.identity_verified !== true ||
      raw.chain_id !== "creg-r9-testnet-2026-12-21" ||
      !/^0x[0-9a-fA-F]{64}$/.test(raw.genesis_commitment) ||
      !/^0x[0-9a-fA-F]{40}$/.test(raw.eth_address) ||
      !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(raw.node_id) ||
      !digest(raw.ed25519_sha256) || !digest(raw.ml_dsa_44_sha256) || !raw.runtime) {
    throw new Error("Candidate identity verification failed.");
  }
  const { state, container_id } = raw.runtime;
  const active = state === "observer" || state === "validator";
  if (active ? !digest(container_id) :
    ((state !== "stopped" && state !== "unsupported") || container_id != null)) {
    throw new Error("Inconsistent runtime information.");
  }
  return { ...raw, runtime: raw.runtime, canStart: state === "stopped", canStop: active };
}

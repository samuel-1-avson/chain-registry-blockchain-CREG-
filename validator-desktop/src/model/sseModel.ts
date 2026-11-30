// SSE connection view (audit findings 14 and 15). Status and events carry the
// connection generation from Rust; anything from an older generation is
// ignored, so a stopped connection can never flip the UI back to live.
import type { SseEnvelopeV2, SseEventPayload, SseStatus } from "../api/tauri.ts";

export const MAX_EVENTS = 250;

export type SseEventRow = { key: string; endpoint: string; envelope: SseEnvelopeV2 };

export type SseView = {
  status: SseStatus;
  /** Endpoint the listed events came from. */
  eventsEndpoint: string | null;
  events: SseEventRow[];
};

export function idleStatus(generation = 0): SseStatus {
  return {
    state: "idle",
    endpoint: null,
    generation,
    attempt: 0,
    retry_in_ms: null,
    message: null,
    last_event_id: null,
    events_received: 0,
    duplicates_dropped: 0,
  };
}

export const initialSseView: SseView = { status: idleStatus(), eventsEndpoint: null, events: [] };

export function applyStatus(view: SseView, status: SseStatus): SseView {
  if (status.generation < view.status.generation) return view;
  // A connection to another endpoint starts a fresh event list; stopping keeps
  // the history visible, labeled with the endpoint it came from.
  const switching = status.endpoint != null && status.endpoint !== view.eventsEndpoint;
  return {
    status,
    eventsEndpoint: switching ? status.endpoint : view.eventsEndpoint,
    events: switching ? [] : view.events,
  };
}

export function applyEvent(view: SseView, payload: SseEventPayload): SseView {
  if (payload.generation !== view.status.generation) return view;
  if (payload.endpoint !== view.eventsEndpoint) return view;
  if (view.events.some((e) => e.key === payload.key)) return view;
  const row = { key: payload.key, endpoint: payload.endpoint, envelope: payload.envelope };
  return { ...view, events: [row, ...view.events].slice(0, MAX_EVENTS) };
}

export function isActive(status: SseStatus): boolean {
  return ["connecting", "connected", "live", "retrying"].includes(status.state);
}

export function stateLabel(status: SseStatus): string {
  switch (status.state) {
    case "retrying": {
      const secs = status.retry_in_ms != null ? Math.ceil(status.retry_in_ms / 1000) : null;
      return `retrying${secs != null ? ` in ${secs} s` : ""} (attempt ${status.attempt})`;
    }
    case "connected":
      return "connected, waiting for first event";
    case "failed":
      return "failed";
    default:
      return status.state;
  }
}

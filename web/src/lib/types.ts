// Wire types for the airlock hub. They mirror internal/event and internal/server.

export type EventStatus = "ALLOWED" | "BLOCKED" | "ASKED" | "REDACTED";

export interface AirlockEvent {
  id?: string;
  status: EventStatus;
  outcome?: string;
  server: string;
  tool?: string;
  method?: string;
  rule?: string;
  reason?: string;
  preview?: string;
  timestamp: string;
  latency_ms: number;
  redacted: number;
  deadline?: string;
  simulated?: boolean;
}

export interface RuleInfo {
  name: string;
  action: string;
  tool?: string;
  reason?: string;
}

export interface ServerInfo {
  name: string;
  since: string;
  rules: RuleInfo[];
}

export interface Metrics {
  allowed: number;
  blocked: number;
  asked: number;
  redacted: number;
  redacted_secrets: number;
  avg_latency_ms: number;
}

export interface StatusResponse {
  started: string;
  servers: ServerInfo[];
  defaults: RuleInfo[];
  metrics: Metrics;
  pending: AirlockEvent[];
}

// A frame on /api/events.
export type StreamFrame =
  | { type: "snapshot"; events: AirlockEvent[] }
  | { type: "event"; event: AirlockEvent }
  | { type: "servers" };

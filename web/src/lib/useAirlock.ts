import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { decide, fetchStatus, simulate, type Scenario } from "./api";
import type { AirlockEvent, StatusResponse, StreamFrame } from "./types";

const MAX_EVENTS = 300;
const STATUS_EVERY_MS = 5000;

export interface AirlockState {
  connected: boolean;
  events: AirlockEvent[];
  pending: AirlockEvent[];
  status: StatusResponse | null;
  error: string | null;
  respond: (id: string, approve: boolean) => Promise<void>;
  runSimulation: (scenario: Scenario) => Promise<void>;
}

// derivePending returns the ASKED prompts with no outcome yet. The gate sends
// one ASKED event when a prompt opens and a second, with an outcome, when it closes.
export function derivePending(events: AirlockEvent[]): AirlockEvent[] {
  const open = new Map<string, AirlockEvent>();
  for (const e of events) {
    if (e.status !== "ASKED" || !e.id) continue;
    if (e.outcome) open.delete(e.id);
    else open.set(e.id, e);
  }
  return [...open.values()];
}

// useAirlock keeps the dashboard in step with the hub: it streams events over
// SSE, refreshes status when servers or prompts change, and polls status as a backstop.
export function useAirlock(): AirlockState {
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<AirlockEvent[]>([]);
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);

  const refresh = useCallback(async () => {
    try {
      const st = await fetchStatus();
      if (alive.current) setStatus(st);
    } catch (e) {
      if (alive.current) setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    const es = new EventSource("/api/events");

    es.onopen = () => {
      setConnected(true);
      setError(null);
      void refresh();
    };
    es.onerror = () => {
      // EventSource reconnects by itself and sends a fresh snapshot.
      setConnected(false);
    };
    es.onmessage = (msg) => {
      let frame: StreamFrame;
      try {
        frame = JSON.parse(msg.data) as StreamFrame;
      } catch {
        return;
      }
      switch (frame.type) {
        case "snapshot":
          setEvents(frame.events.slice(-MAX_EVENTS));
          break;
        case "event":
          setEvents((prev) => [...prev, frame.event].slice(-MAX_EVENTS));
          if (frame.event.status === "ASKED") void refresh();
          break;
        case "servers":
          void refresh();
          break;
      }
    };

    void refresh();
    const timer = window.setInterval(refresh, STATUS_EVERY_MS);
    return () => {
      alive.current = false;
      window.clearInterval(timer);
      es.close();
    };
  }, [refresh]);

  const pending = useMemo(() => derivePending(events), [events]);

  const respond = useCallback(
    async (id: string, approve: boolean) => {
      try {
        await decide(id, approve);
        setError(null);
      } catch (e) {
        // 404 means the prompt was already answered, timed out, or the native dialog won.
        // The closing event will remove it from the list, so this is not an error to show.
        const text = errorText(e);
        if (!text.startsWith("404")) setError(text);
      }
    },
    [],
  );

  const runSimulation = useCallback(async (scenario: Scenario) => {
    try {
      await simulate(scenario);
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  return { connected, events, pending, status, error, respond, runSimulation };
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

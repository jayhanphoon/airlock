import { AnimatePresence, motion } from "framer-motion";
import type { AirlockEvent } from "../lib/types";
import StatusBadge from "./StatusBadge";

interface Props {
  events: AirlockEvent[];
}

// LiveTrafficFeed lists recent events, newest first.
export default function LiveTrafficFeed({ events }: Props) {
  const rows = events.slice().reverse().slice(0, 200);
  return (
    <section className="flex min-h-0 flex-col rounded-xl border border-zinc-800 bg-zinc-900/60">
      <header className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
        <h2 className="text-sm font-medium text-zinc-200">Live traffic</h2>
        <span className="text-xs text-zinc-500">{events.length} events</span>
      </header>
      <ul className="max-h-[60vh] flex-1 divide-y divide-zinc-800/70 overflow-y-auto">
        <AnimatePresence initial={false}>
          {rows.map((e, i) => (
            <motion.li
              key={`${e.timestamp}-${i}-${e.id ?? ""}-${e.status}`}
              layout="position"
              initial={{ opacity: 0, x: -8 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
              className="grid grid-cols-[auto_1fr_auto] items-start gap-3 px-4 py-2.5 text-sm"
            >
              <div className="pt-0.5">
                <StatusBadge status={e.status} />
              </div>
              <div className="min-w-0">
                <div className="truncate text-zinc-100">
                  <span className="font-mono">{e.tool || e.method || "—"}</span>
                  <span className="text-zinc-500"> · {e.server}</span>
                  {e.simulated && <span className="ml-2 text-[11px] text-zinc-500">simulated</span>}
                </div>
                <div className="truncate text-xs text-zinc-400">{describe(e)}</div>
              </div>
              <div className="whitespace-nowrap text-right font-mono text-[11px] text-zinc-500">
                <div>{new Date(e.timestamp).toLocaleTimeString()}</div>
                {e.latency_ms > 0 && <div>{e.latency_ms.toFixed(1)} ms</div>}
              </div>
            </motion.li>
          ))}
        </AnimatePresence>
        {rows.length === 0 && (
          <li className="px-4 py-10 text-center text-sm text-zinc-500">
            No traffic yet. Start a wrapped client, or press “Run simulation”.
          </li>
        )}
      </ul>
    </section>
  );
}

// describe gives one line of context for an event. It never shows argument
// values, only rule names, reasons, outcomes and counts.
function describe(e: AirlockEvent): string {
  switch (e.status) {
    case "REDACTED":
      return `${e.redacted} secret${e.redacted === 1 ? "" : "s"} removed from the response`;
    case "BLOCKED":
      return [e.outcome, e.rule && `rule ${e.rule}`, e.reason].filter(Boolean).join(" · ") || "blocked";
    case "ASKED":
      return e.outcome ? `approval ${e.outcome}` : `waiting for approval${e.rule ? ` · rule ${e.rule}` : ""}`;
    case "ALLOWED":
      return e.outcome === "approved" ? "approved by you" : e.rule ? `rule ${e.rule}` : "allowed";
  }
}

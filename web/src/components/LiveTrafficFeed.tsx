import { AnimatePresence, motion } from "framer-motion";
import type { AirlockEvent } from "../lib/types";
import StatusBadge from "./StatusBadge";

interface Props {
  events: AirlockEvent[];
}

// LiveTrafficFeed lists recent events, newest first. popLayout lets new rows
// slide and scale in while the rest of the list glides to make room.
export default function LiveTrafficFeed({ events }: Props) {
  const rows = events.slice().reverse().slice(0, 200);
  const keys = stableKeys(rows);
  return (
    <section className="glass flex min-h-0 flex-col overflow-hidden rounded-xl border border-zinc-800/80">
      <header className="flex items-center justify-between border-b border-zinc-800/80 px-4 py-3">
        <h2 className="text-sm font-medium text-zinc-200">Live traffic</h2>
        <span className="font-mono-ui text-[11px] text-zinc-500">{events.length} events</span>
      </header>
      <ul className="max-h-[60vh] flex-1 overflow-y-auto">
        <AnimatePresence mode="popLayout" initial={false}>
          {rows.map((e, i) => (
            <motion.li
              key={keys[i]}
              layout
              initial={{ opacity: 0, x: -16, scale: 0.96 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, scale: 0.96 }}
              transition={{ type: "spring", stiffness: 420, damping: 34 }}
              className="relative grid grid-cols-[auto_1fr_auto] items-start gap-3 border-b border-zinc-800/60 py-2.5 pl-10 pr-4 text-sm last:border-b-0"
            >
              <span aria-hidden className="absolute bottom-0 left-[18px] top-0 w-px bg-gradient-to-b from-zinc-700 to-zinc-800/40" />
              <span aria-hidden className={`absolute left-[14px] top-4 size-2.5 rounded-full ring-4 ring-[#0b0b0e] ${dotTone(e.status)}`} />
              <div className="pt-0.5">
                <StatusBadge status={e.status} />
              </div>
              <div className="min-w-0">
                <div className="truncate text-zinc-100">
                  <span className="font-mono-ui">{e.tool || e.method || "—"}</span>
                  <span className="text-zinc-500"> · {e.server}</span>
                  {e.simulated && (
                    <span className="ml-2 rounded bg-zinc-800 px-1.5 py-px text-[10px] uppercase tracking-wider text-zinc-400">
                      sim
                    </span>
                  )}
                </div>
                <div className="truncate text-xs text-zinc-400">{describe(e)}</div>
              </div>
              <div className="font-mono-ui whitespace-nowrap text-right text-[11px] text-zinc-500">
                <div>{new Date(e.timestamp).toLocaleTimeString()}</div>
                {e.latency_ms > 0 && <div>{e.latency_ms.toFixed(1)} ms</div>}
              </div>
            </motion.li>
          ))}
        </AnimatePresence>
        {rows.length === 0 && (
          <li className="px-4 py-12 text-center text-sm text-zinc-500">
            No traffic yet. Start a wrapped client, or fire a scenario above.
          </li>
        )}
      </ul>
    </section>
  );
}

// stableKeys gives each row a key from its content, plus a count for repeats.
// Keys must not depend on position: a new event shifts every row down, and a
// positional key would re-animate the whole list.
function stableKeys(rows: AirlockEvent[]): string[] {
  const seen = new Map<string, number>();
  return rows.map((e) => {
    const base = `${e.timestamp}|${e.status}|${e.id ?? ""}|${e.outcome ?? ""}|${e.server}|${e.tool ?? ""}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return `${base}#${n}`;
  });
}

// dotTone colours the timeline node by what happened.
function dotTone(status: AirlockEvent["status"]): string {
  switch (status) {
    case "ALLOWED":
      return "bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.7)]";
    case "BLOCKED":
      return "bg-rose-400 shadow-[0_0_10px_rgba(251,113,133,0.7)]";
    case "ASKED":
      return "bg-amber-400 shadow-[0_0_10px_rgba(251,191,36,0.7)]";
    case "REDACTED":
      return "bg-violet-400 shadow-[0_0_10px_rgba(167,139,250,0.7)]";
  }
}

// describe gives one line of context. It never shows argument values, only
// rule names, reasons, outcomes and counts.
function describe(e: AirlockEvent): string {
  switch (e.status) {
    case "REDACTED":
      return [`${e.redacted} secret${e.redacted === 1 ? "" : "s"} removed`, e.reason].filter(Boolean).join(" · ");
    case "BLOCKED":
      return [e.outcome, e.rule && `rule ${e.rule}`, e.reason].filter(Boolean).join(" · ") || "blocked";
    case "ASKED":
      return e.outcome ? `approval ${e.outcome}` : `waiting for approval${e.rule ? ` · rule ${e.rule}` : ""}`;
    case "ALLOWED":
      return e.outcome === "approved" ? "approved by you" : e.rule ? `rule ${e.rule}` : "allowed";
  }
}

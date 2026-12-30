import { AnimatePresence, motion } from "framer-motion";
import { ChevronDown, Server } from "lucide-react";
import { useState } from "react";
import type { RuleInfo, ServerInfo } from "../lib/types";

interface Props {
  servers: ServerInfo[];
  defaults: RuleInfo[];
}

// ServerList shows the downstream servers with a live proxy, their rules, and the built-in defaults.
export default function ServerList({ servers, defaults }: Props) {
  return (
    <section className="glass rounded-xl border border-zinc-800/80">
      <header className="border-b border-zinc-800/80 px-4 py-3">
        <h2 className="text-sm font-medium text-zinc-200">Servers</h2>
      </header>
      <div className="divide-y divide-zinc-800/60">
        {servers.length === 0 && (
          <p className="px-4 py-6 text-sm text-zinc-500">
            No proxy is connected. Run a wrapped client, or start one with <code className="font-mono-ui">--ui</code>.
          </p>
        )}
        <AnimatePresence initial={false}>
          {servers.map((s) => (
            <motion.div key={s.name} initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }}>
              <ServerRow server={s} />
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
      <details className="group border-t border-zinc-800/80">
        <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-sm text-zinc-300">
          Built-in rules ({defaults.length})
          <ChevronDown className="size-4 text-zinc-500 transition group-open:rotate-180" aria-hidden />
        </summary>
        <RuleList rules={defaults} />
      </details>
    </section>
  );
}

function ServerRow({ server }: { server: ServerInfo }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="px-4 py-3">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between text-left"
        aria-expanded={open}
      >
        <span className="flex items-center gap-2 text-sm text-zinc-100">
          <span className="relative flex size-2">
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-400/60" />
            <span className="relative inline-flex size-2 rounded-full bg-emerald-400" />
          </span>
          <Server className="size-4 text-zinc-500" aria-hidden />
          <span className="font-mono-ui">{server.name}</span>
        </span>
        <span className="font-mono-ui text-[11px] text-zinc-500">{server.rules.length} rules</span>
      </button>
      {open && <RuleList rules={server.rules} />}
    </div>
  );
}

function RuleList({ rules }: { rules: RuleInfo[] }) {
  if (rules.length === 0) return <p className="px-4 pb-3 text-xs text-zinc-500">No rules.</p>;
  return (
    <ul className="space-y-1.5 px-4 pb-3 pt-1">
      {rules.map((r, i) => (
        <li key={`${r.name}-${i}`} className="flex items-start justify-between gap-3 text-xs">
          <span className="min-w-0 truncate text-zinc-300">
            {r.name || "(unnamed)"}
            {r.tool && <span className="text-zinc-500"> · {r.tool}</span>}
          </span>
          <span className={`font-mono-ui shrink-0 uppercase ${actionTone(r.action)}`}>{r.action}</span>
        </li>
      ))}
    </ul>
  );
}

function actionTone(action: string): string {
  switch (action) {
    case "block":
      return "text-rose-300";
    case "ask":
      return "text-amber-300";
    default:
      return "text-emerald-300";
  }
}

import { AnimatePresence, motion } from "framer-motion";
import { ShieldQuestion } from "lucide-react";
import { useEffect, useState } from "react";
import type { AirlockEvent } from "../lib/types";

interface Props {
  prompt: AirlockEvent | undefined;
  onRespond: (id: string, approve: boolean) => void;
}

// ApprovalModal asks about the oldest open prompt. Deny is the default. Escape
// denies. The native OS dialog may answer first; then this closes on its own.
export default function ApprovalModal({ prompt, onRespond }: Props) {
  const now = useNow(250);
  const id = prompt?.id;

  useEffect(() => {
    if (!id) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") onRespond(id, false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [id, onRespond]);

  return (
    <AnimatePresence>
      {prompt && (
        <motion.div
          key="scrim"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          role="dialog"
          aria-modal="true"
          aria-labelledby="approval-title"
        >
          <motion.div
            key={prompt.id}
            className="w-full max-w-md rounded-2xl border border-amber-500/30 bg-zinc-900 p-6 shadow-2xl"
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.98 }}
            transition={{ type: "spring", stiffness: 380, damping: 30 }}
          >
            <div className="flex items-start gap-3">
              <div className="rounded-lg bg-amber-500/15 p-2 text-amber-300">
                <ShieldQuestion className="size-5" aria-hidden />
              </div>
              <div className="min-w-0 flex-1">
                <h3 id="approval-title" className="text-base font-semibold text-zinc-100">
                  Approve this tool call?
                </h3>
                <p className="mt-1 text-sm text-zinc-400">
                  An AI assistant wants to run <span className="font-mono text-zinc-200">{prompt.tool}</span> on{" "}
                  <span className="text-zinc-200">{prompt.server}</span>.
                </p>
              </div>
            </div>

            <dl className="mt-5 space-y-2 rounded-xl bg-zinc-950/60 p-4 text-sm">
              {prompt.rule && <Row label="Rule" value={prompt.rule} />}
              {prompt.reason && <Row label="Why" value={prompt.reason} />}
              {prompt.preview && <Row label="Matched" value={prompt.preview} mono />}
            </dl>

            <div className="mt-4 flex items-center justify-between text-xs text-zinc-500">
              <span>{countdown(prompt.deadline, now)}</span>
              <span>Esc denies</span>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-3">
              <button
                type="button"
                autoFocus
                onClick={() => onRespond(prompt.id!, false)}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-4 py-2.5 text-sm font-medium text-zinc-100 transition hover:bg-zinc-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400"
              >
                Deny
              </button>
              <button
                type="button"
                onClick={() => onRespond(prompt.id!, true)}
                className="rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
              >
                Approve
              </button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[5rem_1fr] gap-2">
      <dt className="text-zinc-500">{label}</dt>
      <dd className={`break-words text-zinc-200 ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>
  );
}

function useNow(everyMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), everyMs);
    return () => window.clearInterval(t);
  }, [everyMs]);
  return now;
}

function countdown(deadline: string | undefined, now: number): string {
  if (!deadline) return "";
  const ms = new Date(deadline).getTime() - now;
  if (ms <= 0) return "Time is up. This will be denied.";
  return `Denied automatically in ${Math.ceil(ms / 1000)}s`;
}

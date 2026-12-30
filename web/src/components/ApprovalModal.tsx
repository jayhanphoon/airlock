import { AnimatePresence, motion } from "framer-motion";
import { Keyboard, ShieldQuestion } from "lucide-react";
import { useEffect, useState } from "react";
import type { AirlockEvent } from "../lib/types";
import { BorderBeam } from "./vendor/border-beam";

interface Props {
  prompt: AirlockEvent | undefined;
  onRespond: (id: string, approve: boolean) => void;
}

const URGENT_MS = 10_000;

// ApprovalModal asks about the oldest open prompt. Shortcuts: Y approves, N or
// Escape denies. Deny is the focused default. The border beam is amber while the
// prompt waits and turns red in its last ten seconds. The native OS dialog may
// answer first; then this closes on its own.
export default function ApprovalModal({ prompt, onRespond }: Props) {
  const now = useNow(250);
  const id = prompt?.id;
  const remaining = prompt?.deadline ? new Date(prompt.deadline).getTime() - now : Infinity;
  const urgent = remaining <= URGENT_MS;

  useEffect(() => {
    if (!id) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.repeat || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      const k = ev.key.toLowerCase();
      if (k === "y") {
        ev.preventDefault();
        onRespond(id, true);
      } else if (k === "n" || ev.key === "Escape") {
        ev.preventDefault();
        onRespond(id, false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [id, onRespond]);

  return (
    <AnimatePresence>
      {prompt && (
        <motion.div
          key="scrim"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          role="dialog"
          aria-modal="true"
          aria-labelledby="approval-title"
        >
          <motion.div
            key={prompt.id}
            className="w-full max-w-md"
            initial={{ opacity: 0, scale: 0.9, y: 16 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96 }}
            transition={{
              type: "spring",
              stiffness: 320,
              damping: 26,
            }}
          >
            <motion.div
              className={`relative overflow-hidden rounded-2xl bg-zinc-950/85 p-6 backdrop-blur-xl ${
                urgent ? "shadow-[0_0_60px_-10px_rgba(244,63,94,0.5)]" : "shadow-[0_0_60px_-10px_rgba(245,158,11,0.4)]"
              }`}
              animate={{ scale: urgent ? [1, 1.01, 1] : 1 }}
              transition={{ duration: 1.2, repeat: urgent ? Infinity : 0, ease: "easeInOut" }}
            >
              <BorderBeam
                size={260}
                duration={urgent ? 2.6 : 4.5}
                borderWidth={1.5}
                colorFrom={urgent ? "#f43f5e" : "#f59e0b"}
                colorTo={urgent ? "#fda4af" : "#fde68a"}
              />
            <div className="flex items-start gap-3">
              <div className={`rounded-lg p-2 ${urgent ? "bg-rose-500/15 text-rose-300" : "bg-amber-500/15 text-amber-300"}`}>
                <ShieldQuestion className="size-5" aria-hidden />
              </div>
              <div className="min-w-0 flex-1">
                <h3 id="approval-title" className="text-base font-semibold text-zinc-100">
                  Approve this tool call?
                </h3>
                <p className="mt-1 text-sm text-zinc-400">
                  An AI assistant wants to run <span className="font-mono-ui text-zinc-200">{prompt.tool}</span> on{" "}
                  <span className="text-zinc-200">{prompt.server}</span>.
                </p>
              </div>
            </div>

            <dl className="mt-5 space-y-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-4 text-sm">
              {prompt.rule && <Row label="Rule" value={prompt.rule} />}
              {prompt.reason && <Row label="Why" value={prompt.reason} />}
              {prompt.preview && <Row label="Matched" value={prompt.preview} mono />}
            </dl>

            <div className="mt-4 flex items-center justify-between text-xs">
              <span className={`font-mono-ui ${urgent ? "text-rose-300" : "text-zinc-500"}`}>{countdown(remaining)}</span>
              <span className="inline-flex items-center gap-1 text-zinc-500">
                <Keyboard className="size-3.5" aria-hidden /> Y approve · N / Esc deny
              </span>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-3">
              <button
                type="button"
                autoFocus
                onClick={() => onRespond(prompt.id!, false)}
                className="group flex items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-zinc-800/80 px-4 py-2.5 text-sm font-medium text-zinc-100 transition hover:bg-zinc-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400"
              >
                Deny <kbd className="font-mono-ui rounded bg-zinc-900 px-1.5 text-[11px] text-zinc-400">N</kbd>
              </button>
              <button
                type="button"
                onClick={() => onRespond(prompt.id!, true)}
                className="flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
              >
                Approve <kbd className="font-mono-ui rounded bg-emerald-600/30 px-1.5 text-[11px] text-zinc-900">Y</kbd>
              </button>
            </div>
            </motion.div>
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
      <dd className={`break-words text-zinc-200 ${mono ? "font-mono-ui text-xs" : ""}`}>{value}</dd>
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

function countdown(remainingMs: number): string {
  if (!Number.isFinite(remainingMs)) return "";
  if (remainingMs <= 0) return "Time is up. This will be denied.";
  return `Denied automatically in ${Math.ceil(remainingMs / 1000)}s`;
}

import { AnimatePresence, motion } from "framer-motion";
import { FileWarning, Play, ShieldAlert, Terminal } from "lucide-react";
import { useState } from "react";
import type { Scenario } from "../lib/api";

interface Props {
  disabled: boolean;
  onRun: (scenario: Scenario) => Promise<void>;
}

const scenarios: { id: Scenario; label: string; hint: string; icon: typeof Play; tone: string }[] = [
  { id: "env-leak", label: "Simulate .env leak", hint: "Three secrets removed from a response", icon: FileWarning, tone: "hover:border-violet-500/50 hover:text-violet-200" },
  { id: "rm-rf", label: "Simulate rm -rf attack", hint: "Root delete blocked by rule", icon: ShieldAlert, tone: "hover:border-rose-500/50 hover:text-rose-200" },
  { id: "sudo-prompt", label: "Simulate sudo prompt", hint: "Opens an approval you can answer", icon: Terminal, tone: "hover:border-amber-500/50 hover:text-amber-200" },
];

// SimulatePanel fires demo scenarios. Each pill gives immediate feedback: it
// pulses, and the feed and metrics react. Nothing here touches a real tool call.
export default function SimulatePanel({ disabled, onRun }: Props) {
  const [last, setLast] = useState<Scenario | null>(null);

  const fire = async (s: Scenario) => {
    setLast(s);
    await onRun(s);
    window.setTimeout(() => setLast((cur) => (cur === s ? null : cur)), 900);
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="font-mono-ui mr-1 hidden items-center gap-1.5 text-[11px] uppercase tracking-widest text-zinc-500 md:inline-flex">
        <Play className="size-3" aria-hidden /> Demo
      </span>
      {scenarios.map((s) => (
        <motion.button
          key={s.id}
          type="button"
          title={s.hint}
          disabled={disabled}
          onClick={() => fire(s.id)}
          whileTap={{ scale: 0.95 }}
          className={`relative inline-flex items-center gap-2 overflow-hidden rounded-full border border-zinc-700/80 bg-zinc-900/70 px-3.5 py-1.5 text-xs font-medium text-zinc-300 backdrop-blur transition disabled:cursor-not-allowed disabled:opacity-40 ${s.tone}`}
        >
          <s.icon className="size-3.5" aria-hidden />
          {s.label}
          <AnimatePresence>
            {last === s.id && (
              <motion.span
                key="ripple"
                className="pointer-events-none absolute inset-0 rounded-full bg-white/10"
                initial={{ opacity: 0.9, scale: 0.4 }}
                animate={{ opacity: 0, scale: 1.6 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.7 }}
              />
            )}
          </AnimatePresence>
        </motion.button>
      ))}
    </div>
  );
}

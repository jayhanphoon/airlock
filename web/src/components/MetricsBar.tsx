import { motion } from "framer-motion";
import { EyeOff, Gauge, ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import type { Metrics } from "../lib/types";

interface Props {
  metrics: Metrics | null;
}

// MetricsBar shows lifetime counters since the hub started.
export default function MetricsBar({ metrics }: Props) {
  const m = metrics ?? { allowed: 0, blocked: 0, asked: 0, redacted: 0, redacted_secrets: 0, avg_latency_ms: 0 };
  const cards = [
    { label: "Allowed", value: m.allowed, icon: ShieldCheck, tone: "text-emerald-300" },
    { label: "Blocked", value: m.blocked, icon: ShieldX, tone: "text-rose-300" },
    { label: "Asked", value: m.asked, icon: ShieldQuestion, tone: "text-amber-300" },
    { label: "Secrets redacted", value: m.redacted_secrets, icon: EyeOff, tone: "text-violet-300" },
    { label: "Avg latency", value: `${m.avg_latency_ms.toFixed(1)} ms`, icon: Gauge, tone: "text-sky-300" },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
      {cards.map((c, i) => (
        <motion.div
          key={c.label}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: i * 0.04, duration: 0.25 }}
          className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
        >
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>{c.label}</span>
            <c.icon className={`size-4 ${c.tone}`} aria-hidden />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-zinc-100">{c.value}</div>
        </motion.div>
      ))}
    </div>
  );
}

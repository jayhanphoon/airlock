import { motion } from "framer-motion";
import { EyeOff, Gauge, ShieldCheck, ShieldQuestion, ShieldX, type LucideIcon } from "lucide-react";
import type { Metrics } from "../lib/types";
import AnimatedNumber from "./AnimatedNumber";
import SpotlightCard from "./SpotlightCard";

interface Props {
  metrics: Metrics | null;
}

interface Card {
  label: string;
  value: number;
  suffix?: string;
  decimals?: number;
  icon: LucideIcon;
  tone: string;
  glow: string;
  beam: [string, string];
}

// MetricsBar shows lifetime counters since the hub started. Numbers roll up on change.
export default function MetricsBar({ metrics }: Props) {
  const m = metrics ?? { allowed: 0, blocked: 0, asked: 0, redacted: 0, redacted_secrets: 0, avg_latency_ms: 0 };
  const cards: Card[] = [
    { label: "Allowed", value: m.allowed, icon: ShieldCheck, tone: "text-emerald-300", glow: "from-emerald-500/20", beam: ["#10b981", "#6ee7b7"] },
    { label: "Blocked", value: m.blocked, icon: ShieldX, tone: "text-rose-300", glow: "from-rose-500/20", beam: ["#f43f5e", "#fda4af"] },
    { label: "Asked", value: m.asked, icon: ShieldQuestion, tone: "text-amber-300", glow: "from-amber-500/20", beam: ["#f59e0b", "#fde68a"] },
    { label: "Secrets redacted", value: m.redacted_secrets, icon: EyeOff, tone: "text-violet-300", glow: "from-violet-500/20", beam: ["#8b5cf6", "#c4b5fd"] },
    { label: "Avg latency", value: m.avg_latency_ms, decimals: 1, suffix: " ms", icon: Gauge, tone: "text-sky-300", glow: "from-sky-500/20", beam: ["#0ea5e9", "#7dd3fc"] },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
      {cards.map((c, i) => (
        <motion.div
          key={c.label}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: i * 0.05, type: "spring", stiffness: 260, damping: 26 }}
        >
          <SpotlightCard className="h-full p-4" beam={i < 3} beamFrom={c.beam[0]} beamTo={c.beam[1]}>
            <div className={`pointer-events-none absolute -top-10 -right-10 size-28 rounded-full bg-gradient-to-br ${c.glow} to-transparent opacity-60 blur-2xl`} />
            <div className="relative flex items-center justify-between text-xs text-zinc-400">
              <span>{c.label}</span>
              <c.icon className={`size-4 ${c.tone}`} aria-hidden />
            </div>
            <div className="font-mono-ui relative mt-2 text-2xl font-semibold text-zinc-100">
              <AnimatedNumber value={c.value} decimals={c.decimals} suffix={c.suffix} />
            </div>
          </SpotlightCard>
        </motion.div>
      ))}
    </div>
  );
}

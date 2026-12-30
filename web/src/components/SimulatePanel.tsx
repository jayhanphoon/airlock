import { Play, FileWarning, ShieldAlert, Terminal } from "lucide-react";
import type { Scenario } from "../lib/api";
import SparkleShimmerButton from "./vendor/sparkle-shimmer-button";

interface Props {
  disabled: boolean;
  onRun: (scenario: Scenario) => Promise<void>;
}

const scenarios: { id: Scenario; label: string; hint: string; icon: typeof Play; tone: string }[] = [
  { id: "env-leak", label: "Simulate .env leak", hint: "Three secrets removed from a response", icon: FileWarning, tone: "hover:border-violet-500/50 hover:text-violet-200" },
  { id: "rm-rf", label: "Simulate rm -rf attack", hint: "Root delete blocked by rule", icon: ShieldAlert, tone: "hover:border-rose-500/50 hover:text-rose-200" },
  { id: "sudo-prompt", label: "Simulate sudo prompt", hint: "Opens an approval you can answer", icon: Terminal, tone: "hover:border-amber-500/50 hover:text-amber-200" },
];

// SimulatePanel fires demo scenarios. The pills are sparkle-shimmer buttons, and
// the feed and metrics react to the events they produce. Nothing here touches a real tool call.
export default function SimulatePanel({ disabled, onRun }: Props) {
  const fire = (s: Scenario) => onRun(s);

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="font-mono-ui mr-1 hidden items-center gap-1.5 text-[11px] uppercase tracking-widest text-zinc-500 md:inline-flex">
        <Play className="size-3" aria-hidden /> Demo
      </span>
      {scenarios.map((s) => (
        <SparkleShimmerButton
          key={s.id}
          label={s.label}
          title={s.hint}
          size="sm"
          preset="obsidian"
          theme="dark"
          shimmerTrigger="loop"
          disabled={disabled}
          onClick={() => fire(s.id)}
          className={s.tone}
        />
      ))}
    </div>
  );
}

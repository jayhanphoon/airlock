import { motion } from "framer-motion";
import { Play, ShieldCheck, Wifi, WifiOff } from "lucide-react";
import { useState } from "react";
import ApprovalModal from "./components/ApprovalModal";
import LiveTrafficFeed from "./components/LiveTrafficFeed";
import MetricsBar from "./components/MetricsBar";
import ServerList from "./components/ServerList";
import { useAirlock } from "./lib/useAirlock";

export default function App() {
  const { connected, events, pending, status, error, respond, runSimulation } = useAirlock();
  const [running, setRunning] = useState(false);

  const simulate = async () => {
    setRunning(true);
    await runSimulation();
    window.setTimeout(() => setRunning(false), 600);
  };

  return (
    <div className="min-h-screen bg-zinc-950">
      <header className="sticky top-0 z-10 border-b border-zinc-800/80 bg-zinc-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <ShieldCheck className="size-5 text-emerald-400" aria-hidden />
            <h1 className="text-base font-semibold tracking-tight">airlock</h1>
            <span className="text-xs text-zinc-500">local MCP gateway</span>
          </div>
          <div className="flex items-center gap-4">
            <ConnectionPill connected={connected} />
            <motion.button
              type="button"
              onClick={simulate}
              disabled={running || !connected}
              whileTap={{ scale: 0.97 }}
              className="inline-flex items-center gap-2 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 transition hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="size-3.5" aria-hidden />
              Run simulation
            </motion.button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-6">
        {error && (
          <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">
            {error}
          </div>
        )}
        <MetricsBar metrics={status?.metrics ?? null} />
        <div className="grid gap-6 lg:grid-cols-[1fr_340px]">
          <LiveTrafficFeed events={events} />
          <ServerList servers={status?.servers ?? []} defaults={status?.defaults ?? []} />
        </div>
      </main>

      <ApprovalModal prompt={pending[0]} onRespond={respond} />
    </div>
  );
}

function ConnectionPill({ connected }: { connected: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs ring-1 ring-inset ${
        connected
          ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
          : "bg-zinc-800 text-zinc-400 ring-zinc-700"
      }`}
    >
      {connected ? <Wifi className="size-3.5" aria-hidden /> : <WifiOff className="size-3.5" aria-hidden />}
      {connected ? "live" : "reconnecting"}
    </span>
  );
}

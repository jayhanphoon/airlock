import { motion } from "framer-motion";
import { ShieldCheck, Wifi, WifiOff } from "lucide-react";
import ApprovalModal from "./components/ApprovalModal";
import LiveTrafficFeed from "./components/LiveTrafficFeed";
import MetricsBar from "./components/MetricsBar";
import ServerList from "./components/ServerList";
import SimulatePanel from "./components/SimulatePanel";
import { useAirlock } from "./lib/useAirlock";

export default function App() {
  const { connected, events, pending, status, error, respond, runSimulation } = useAirlock();

  return (
    <div className="spotlight-grid min-h-screen">
      <header className="sticky top-0 z-20 border-b border-zinc-800/80 bg-[#09090b]/70 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <motion.div
              initial={{ rotate: -12, scale: 0.8 }}
              animate={{ rotate: 0, scale: 1 }}
              transition={{ type: "spring", stiffness: 300, damping: 16 }}
              className="rounded-lg bg-emerald-500/15 p-1.5 ring-1 ring-emerald-500/30"
            >
              <ShieldCheck className="size-4 text-emerald-400" aria-hidden />
            </motion.div>
            <h1 className="text-[15px] font-semibold tracking-tight">airlock</h1>
            <span className="hidden text-xs text-zinc-500 sm:inline">local MCP gateway</span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <SimulatePanel disabled={!connected} onRun={runSimulation} />
            <ConnectionPill connected={connected} />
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
      className={`font-mono-ui inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] ring-1 ring-inset ${
        connected
          ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/25"
          : "bg-zinc-800/80 text-zinc-400 ring-zinc-700"
      }`}
    >
      {connected ? <Wifi className="size-3.5" aria-hidden /> : <WifiOff className="size-3.5" aria-hidden />}
      {connected ? "LIVE" : "RECONNECTING"}
    </span>
  );
}

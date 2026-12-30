import type { EventStatus } from "../lib/types";

const styles: Record<EventStatus, string> = {
  ALLOWED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  BLOCKED: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  ASKED: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  REDACTED: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
};

export default function StatusBadge({ status }: { status: EventStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold tracking-wide ring-1 ring-inset ${styles[status]}`}
    >
      {status}
    </span>
  );
}

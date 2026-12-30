import type { EventStatus } from "../lib/types";

const styles: Record<EventStatus, string> = {
  ALLOWED: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/25",
  BLOCKED: "bg-rose-500/10 text-rose-300 ring-rose-500/25",
  ASKED: "bg-amber-500/10 text-amber-300 ring-amber-500/25",
  REDACTED: "bg-violet-500/10 text-violet-300 ring-violet-500/25",
};

export default function StatusBadge({ status }: { status: EventStatus }) {
  return (
    <span
      className={`font-mono-ui inline-flex items-center rounded-md px-2 py-0.5 text-[10.5px] font-semibold tracking-wider ring-1 ring-inset ${styles[status]}`}
    >
      {status}
    </span>
  );
}

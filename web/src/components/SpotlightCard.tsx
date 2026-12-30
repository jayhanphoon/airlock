import { motion, useMotionTemplate, useMotionValue } from "framer-motion";
import type { PointerEvent, ReactNode } from "react";
import { BorderBeam } from "./vendor/border-beam";

interface Props {
  children: ReactNode;
  className?: string;
  beamFrom?: string;
  beamTo?: string;
  beam?: boolean;
}

// SpotlightCard follows the pointer with a soft light and can carry a border
// beam (the vendored 21st.dev component). The light is a motion template, so
// moving the pointer does not re-render React.
export default function SpotlightCard({ children, className = "", beamFrom = "#10b981", beamTo = "#6ee7b7", beam = true }: Props) {
  const x = useMotionValue(-200);
  const y = useMotionValue(-200);
  const background = useMotionTemplate`radial-gradient(260px circle at ${x}px ${y}px, rgba(255,255,255,0.09), transparent 70%)`;

  const onMove = (e: PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    x.set(e.clientX - r.left);
    y.set(e.clientY - r.top);
  };
  const onLeave = () => {
    x.set(-200);
    y.set(-200);
  };

  return (
    <motion.div
      onPointerMove={onMove}
      onPointerLeave={onLeave}
      className={`group relative overflow-hidden rounded-xl border border-zinc-800/80 bg-zinc-900/55 backdrop-blur-md ${className}`}
    >
      <motion.div aria-hidden className="pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover:opacity-100" style={{ background }} />
      {beam && <BorderBeam size={180} duration={12} borderWidth={1} colorFrom={beamFrom} colorTo={beamTo} />}
      <div className="relative">{children}</div>
    </motion.div>
  );
}

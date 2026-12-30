import { motion } from "framer-motion";
import type { ReactNode } from "react";

interface Props {
  children: ReactNode;
  className?: string;
  /** Seconds for one lap of the beam around the border. */
  duration?: number;
  /** Beam colour, as a CSS colour. */
  color?: string;
}

// BorderBeam sends a light around the edge of its child. A conic gradient
// rotates behind the content and is masked to a 1px ring, so only the border
// shows. The technique follows the common Magic UI / 21st.dev border-beam
// pattern, written here from scratch.
export default function BorderBeam({ children, className = "", duration = 6, color = "rgba(16,185,129,0.9)" }: Props) {
  const ring: React.CSSProperties = {
    background: `conic-gradient(from 0deg, transparent 0deg, transparent 290deg, ${color} 340deg, transparent 360deg)`,
    padding: 1,
    WebkitMask: "linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0)",
    WebkitMaskComposite: "xor",
    mask: "linear-gradient(#000 0 0) content-box exclude, linear-gradient(#000 0 0)",
    maskComposite: "exclude",
  };
  return (
    <div className={`relative rounded-xl ${className}`}>
      <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]">
        <motion.div
          className="absolute left-1/2 top-1/2 aspect-square w-[200%] -translate-x-1/2 -translate-y-1/2"
          animate={{ rotate: 360 }}
          transition={{ duration, repeat: Infinity, ease: "linear" }}
          style={ring}
        />
      </div>
      <div className="relative rounded-[inherit]">{children}</div>
    </div>
  );
}

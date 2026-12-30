import { motion, useSpring } from "framer-motion";
import type { ButtonHTMLAttributes, PointerEvent, ReactNode } from "react";
import { useRef } from "react";

interface Props extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> {
  children: ReactNode;
  /** Extra classes for the tone (border and hover colours). */
  tone?: string;
}

// ShimmerButton is a pill with a light sweep that crosses it on a loop, and a
// magnetic pull toward the pointer on a spring. Pressing it squeezes it.
export default function ShimmerButton({ children, tone = "", className = "", disabled, ...rest }: Props) {
  const ref = useRef<HTMLButtonElement>(null);
  const mx = useSpring(0, { stiffness: 260, damping: 18, mass: 0.4 });
  const my = useSpring(0, { stiffness: 260, damping: 18, mass: 0.4 });

  const onMove = (e: PointerEvent<HTMLButtonElement>) => {
    if (disabled || !ref.current) return;
    const r = ref.current.getBoundingClientRect();
    mx.set((e.clientX - r.left - r.width / 2) * 0.22);
    my.set((e.clientY - r.top - r.height / 2) * 0.35);
  };
  const onLeave = () => {
    mx.set(0);
    my.set(0);
  };

  return (
    <motion.button
      ref={ref}
      type="button"
      disabled={disabled}
      onPointerMove={onMove}
      onPointerLeave={onLeave}
      whileTap={{ scale: 0.94 }}
      style={{ x: mx, y: my }}
      className={`relative inline-flex items-center gap-2 overflow-hidden rounded-full border border-zinc-700/80 bg-zinc-900/70 px-3.5 py-1.5 text-xs font-medium text-zinc-300 shadow-[0_0_0_0_rgba(255,255,255,0)] backdrop-blur transition-[border-color,color,box-shadow] duration-300 hover:shadow-[0_0_22px_-4px_rgba(255,255,255,0.25)] disabled:cursor-not-allowed disabled:opacity-40 ${tone} ${className}`}
      {...(rest as object)}
    >
      <motion.span
        aria-hidden
        className="pointer-events-none absolute inset-y-0 left-0 w-1/3 bg-gradient-to-r from-transparent via-white/25 to-transparent"
        initial={{ x: "-120%" }}
        animate={disabled ? { x: "-120%" } : { x: ["-120%", "340%"] }}
        transition={{ duration: 2.6, repeat: Infinity, ease: "easeInOut", repeatDelay: 1.4 }}
      />
      <span className="relative z-10 inline-flex items-center gap-2">{children}</span>
    </motion.button>
  );
}

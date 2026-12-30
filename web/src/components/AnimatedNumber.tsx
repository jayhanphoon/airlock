import { motion, useMotionValue, useSpring, useTransform, animate } from "framer-motion";
import { useEffect } from "react";

interface Props {
  value: number;
  decimals?: number;
  suffix?: string;
}

// AnimatedNumber rolls from the old value to the new one on a spring, so a
// counter visibly ticks up when a secret is redacted or a call is blocked.
export default function AnimatedNumber({ value, decimals = 0, suffix = "" }: Props) {
  const mv = useMotionValue(value);
  const spring = useSpring(mv, { stiffness: 140, damping: 22, mass: 0.6 });
  const text = useTransform(spring, (v) => `${v.toLocaleString(undefined, { maximumFractionDigits: decimals, minimumFractionDigits: decimals })}${suffix}`);

  useEffect(() => {
    const controls = animate(mv, value, { duration: 0.01 });
    return () => controls.stop();
  }, [mv, value]);

  return <motion.span className="tabular-nums">{text}</motion.span>;
}

import { motion } from "framer-motion";

const spring = { type: "spring" as const, stiffness: 300, damping: 20 };

export default function SquashHamburger({ open, mobile = false }: { open: boolean; mobile?: boolean }) {
  const w = mobile ? 15 : 18;
  const h = mobile ? 10 : 12;
  const bar = mobile ? 1.2 : 1.5;
  const mid = (h - bar) / 2;
  const base = { position: "absolute" as const, left: 0, width: w, height: bar, background: "#fff", borderRadius: 2 };
  return (
    <span style={{ position: "relative", width: w, height: h, display: "inline-block" }}>
      <motion.span style={{ ...base, top: 0 }} animate={open ? { y: mid, rotate: 45 } : { y: 0, rotate: 0 }} transition={spring} />
      <motion.span style={{ ...base, top: mid }} animate={open ? { opacity: 0, scaleX: 0 } : { opacity: 1, scaleX: 1 }} transition={spring} />
      <motion.span style={{ ...base, top: h - bar }} animate={open ? { y: -mid, rotate: -45 } : { y: 0, rotate: 0 }} transition={spring} />
    </span>
  );
}

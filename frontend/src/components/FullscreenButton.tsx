import { motion } from "framer-motion";
import { useEffect, useState } from "react";

/** Toggles browser fullscreen for the whole page. */
export default function FullscreenButton({ small = false, className = "" }: { small?: boolean; className?: string }) {
  const [on, setOn] = useState(!!document.fullscreenElement);

  useEffect(() => {
    const sync = () => setOn(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);

  if (!document.fullscreenEnabled) return null;

  const toggle = () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else document.documentElement.requestFullscreen().catch(() => {});
  };

  const size = small ? "w-9 h-9 rounded-[10px] text-[14px]" : "w-12 h-12 rounded-[14px] text-[17px]";
  return (
    <motion.button
      onClick={toggle}
      whileHover={{ scale: 1.05, backgroundColor: "rgba(255,255,255,0.22)" }}
      whileTap={{ scale: 0.95 }}
      title={on ? "Exit full screen" : "Full screen"}
      aria-label={on ? "Exit full screen" : "Full screen"}
      className={`${size} shrink-0 bg-white/15 backdrop-blur-md flex items-center justify-center text-white ${className}`}
    >
      <i className={`bi ${on ? "bi-fullscreen-exit" : "bi-arrows-fullscreen"}`} />
    </motion.button>
  );
}

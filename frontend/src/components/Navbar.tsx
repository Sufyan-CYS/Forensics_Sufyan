import { AnimatePresence, motion } from "framer-motion";
import { useState } from "react";
import FullscreenButton from "./FullscreenButton";
import Logo from "./Logo";
import ScrambleText from "./ScrambleText";
import SquashHamburger from "./SquashHamburger";

const spring = { type: "spring" as const, stiffness: 350, damping: 28 };

const LINKS = [
  { label: "About", to: () => window.innerHeight },
  { label: "Metrics", to: () => window.innerHeight * 2 },
  { label: "Team", to: () => document.getElementById("team")?.offsetTop ?? 0 },
];

function scrollTo(y: number) {
  window.scrollTo({ top: y, behavior: "smooth" });
}

function NavLink({ label, onClick, mobile }: { label: string; onClick: () => void; mobile?: boolean }) {
  const [hover, setHover] = useState(false);
  return (
    <button
      onClick={onClick}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      className={`${mobile ? "text-[13px]" : "text-[16px]"} font-normal text-white/85 hover:text-white whitespace-nowrap`}
    >
      <ScrambleText text={label} isHovered={hover} />
    </button>
  );
}

function LaunchButton({ onLaunch, mobile }: { onLaunch: () => void; mobile?: boolean }) {
  const [hover, setHover] = useState(false);
  return (
    <motion.button
      onClick={onLaunch}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      whileHover={{ scale: 1.03, backgroundColor: "#e2e2e6" }}
      whileTap={{ scale: 0.97 }}
      className={`${mobile ? "h-9 px-3.5 text-[13px] gap-1.5" : "h-12 px-6 text-[15px] gap-2"} bg-white rounded-full text-black flex items-center font-bold`}
    >
      <i className="bi bi-fingerprint" />
      <ScrambleText text="Launch Lab" isHovered={hover} />
    </motion.button>
  );
}

export default function Navbar({ visible, onLaunch }: { visible: boolean; onLaunch: () => void }) {
  const [open, setOpen] = useState(false);

  const go = (y: number) => {
    setOpen(false);
    scrollTo(y);
  };

  return (
    <motion.nav
      initial={{ opacity: 0 }}
      animate={{ opacity: visible ? 1 : 0 }}
      transition={{ duration: 0.8 }}
      className="fixed top-0 left-0 right-0 z-50 h-20 bg-transparent px-4 sm:px-6 md:px-8 flex items-center"
    >
      {/* desktop */}
      <div className="hidden sm:flex w-full items-center justify-between">
        <div className="flex items-center gap-2">
          <motion.button
            onClick={() => go(0)}
            whileHover={{ scale: 1.02, backgroundColor: "rgba(255,255,255,0.22)" }}
            whileTap={{ scale: 0.98 }}
            className={`${open ? "hidden md:flex" : "flex"} h-12 px-5 items-center gap-2.5 bg-white/15 backdrop-blur-md rounded-[14px]`}
          >
            <Logo className="text-white" size={18} />
            <span className="text-[16px] font-medium tracking-tight text-white">Forensics_Sufyan</span>
          </motion.button>

          <motion.div
            animate={{ width: open ? 370 : 48 }}
            transition={spring}
            className="h-12 rounded-[14px] bg-white/15 backdrop-blur-md flex items-center overflow-hidden"
          >
            <motion.button
              onClick={() => setOpen((o) => !o)}
              aria-label="menu"
              animate={open ? { width: 36, height: 36, borderRadius: 11, marginLeft: 6 } : { width: 48, height: 48, borderRadius: 14, marginLeft: 0 }}
              transition={spring}
              className={`shrink-0 flex items-center justify-center ${open ? "bg-white/10 hover:bg-white/20" : ""}`}
            >
              <SquashHamburger open={open} />
            </motion.button>
            <AnimatePresence>
              {open && (
                <motion.div
                  initial={{ opacity: 0, x: 15 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 15 }}
                  transition={{ duration: 0.25 }}
                  className="flex items-center gap-6 pl-5 pr-4"
                >
                  {LINKS.map((l) => (
                    <NavLink key={l.label} label={l.label} onClick={() => go(l.to())} />
                  ))}
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        </div>
        <div className="flex items-center gap-2">
          <FullscreenButton />
          <LaunchButton onLaunch={onLaunch} />
        </div>
      </div>

      {/* mobile */}
      <div className="flex sm:hidden w-full items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 flex-1 min-w-0">
          <motion.button
            onClick={() => go(0)}
            animate={{ width: open ? 0 : "auto", opacity: open ? 0 : 1 }}
            transition={spring}
            className="h-9 px-3 flex items-center gap-2 bg-white/15 backdrop-blur-md rounded-[10px] overflow-hidden shrink-0"
          >
            <Logo className="text-white" size={14} />
            <span className="text-[13px] font-medium tracking-tight text-white whitespace-nowrap">Forensics_Sufyan</span>
          </motion.button>
          <motion.div
            animate={{ width: open ? "100%" : 36 }}
            transition={spring}
            className="h-9 rounded-[10px] bg-white/15 backdrop-blur-md flex items-center overflow-hidden"
          >
            <button onClick={() => setOpen((o) => !o)} aria-label="menu" className="w-9 h-9 shrink-0 flex items-center justify-center">
              <SquashHamburger open={open} mobile />
            </button>
            {open && (
              <motion.div initial={{ opacity: 0, x: 15 }} animate={{ opacity: 1, x: 0 }} className="flex items-center gap-4 pr-3">
                {LINKS.map((l) => (
                  <NavLink key={l.label} label={l.label} onClick={() => go(l.to())} mobile />
                ))}
              </motion.div>
            )}
          </motion.div>
        </div>
        {!open && (
          <div className="flex items-center gap-1.5">
            <FullscreenButton small />
            <LaunchButton onLaunch={onLaunch} mobile />
          </div>
        )}
      </div>
    </motion.nav>
  );
}

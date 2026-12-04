import { motion, useMotionTemplate, useScroll, useSpring, useTransform } from "framer-motion";
import Lenis from "lenis";
import { useEffect, useRef, useState } from "react";
import Logo from "../components/Logo";
import Navbar from "../components/Navbar";
import ScrambleIn from "../components/ScrambleIn";

const CDN = "https://d8j0ntlcm91z4.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/";
const VIDEOS = {
  hero: CDN + "hf_20260622_083515_290e5a10-0b95-41af-a5e2-32b6389baa4d.mp4",
  second: CDN + "hf_20260622_092455_089c54f8-3b03-4966-9df1-e9746063d0ef.mp4",
  metrics: CDN + "hf_20260622_095810_ecea3dd2-fc5e-4e41-8696-4219290b6589.mp4",
  tech: CDN + "hf_20260622_095750_32a52ce0-2005-45c9-9093-41f03fde9530.mp4",
  footer: CDN + "hf_20260622_080203_fd7f4f85-3a86-4837-8192-85e7bfe68e75.mp4",
};
const EASE = [0.215, 0.61, 0.355, 1.0] as const;
const SUPERVISOR_AR = "إشراف أ. إبراهيم شريف";
const SUPERVISOR_EN = "Supervised by Mr. Ibrahim Sharif";

function BgVideo({ src, className = "" }: { src: string; className?: string }) {
  return <video src={src} autoPlay muted loop playsInline className={`absolute inset-0 w-full h-full object-cover ${className}`} />;
}

/* ------------------------------------------------------------------ 1. Hero */
function Hero({ entered }: { entered: boolean }) {
  const video = useRef<HTMLVideoElement>(null);

  // horizontal mouse movement scrubs the paused video (delta based, chained through `seeked`)
  useEffect(() => {
    const v = video.current;
    if (!v) return;
    v.pause();
    v.currentTime = 0;
    let lastX: number | null = null;
    let target = 0;
    let seeking = false;
    const seek = () => {
      if (!v.duration) return;
      if (Math.abs(v.currentTime - target) < 0.01) {
        seeking = false;
        return;
      }
      seeking = true;
      v.currentTime = target;
    };
    const onSeeked = () => seek();
    const onMove = (e: MouseEvent) => {
      if (lastX === null) {
        lastX = e.clientX;
        return;
      }
      const dx = e.clientX - lastX;
      lastX = e.clientX;
      if (!v.duration) return;
      target = Math.min(v.duration - 0.05, Math.max(0, target + (dx / window.innerWidth) * v.duration * 0.8));
      if (!seeking) seek();
    };
    v.addEventListener("seeked", onSeeked);
    window.addEventListener("mousemove", onMove);
    return () => {
      v.removeEventListener("seeked", onSeeked);
      window.removeEventListener("mousemove", onMove);
    };
  }, []);

  const h1 = "text-white font-light leading-[0.95] tracking-[-0.03em] text-[clamp(40px,10vw,100px)]";
  return (
    <section className="relative h-screen h-[100dvh] w-full overflow-hidden">
      <video ref={video} src={VIDEOS.hero} muted playsInline preload="auto" className="absolute inset-0 w-full h-full object-cover" />
      <div className="absolute inset-x-0 bottom-0 h-[55%] pointer-events-none bg-gradient-to-t from-black/75 via-black/30 to-transparent" />
      <div className="absolute inset-0 pointer-events-none opacity-[0.05]" style={{ backgroundImage: "radial-gradient(#ffffff 1px, transparent 1px)", backgroundSize: "24px 24px" }} />
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: entered ? 0.1 : 0 }}
        transition={{ duration: 1 }}
        className="absolute inset-0 flex items-center justify-center pointer-events-none select-none"
        style={{ transform: "translateY(50px)" }}
      >
        <span
          style={{
            fontFamily: '"Anton SC", sans-serif',
            fontSize: "clamp(120px, 30vw, 521px)",
            letterSpacing: "-4px",
            textTransform: "uppercase",
            background: "radial-gradient(circle, rgba(142,127,148,0) 0%, #8E7F94 70%)",
            WebkitBackgroundClip: "text",
            backgroundClip: "text",
            color: "transparent",
            lineHeight: 1,
            whiteSpace: "nowrap",
          }}
        >
          Forensics
        </span>
      </motion.div>

      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: entered ? 1 : 0 }}
        transition={{ duration: 1 }}
        className="relative z-10 h-full flex flex-col px-4 sm:px-6 md:px-8 pt-20 sm:pt-24 pb-8 sm:pb-12"
      >
        <div className="flex-1" />
        <div className="flex flex-col gap-6 md:flex-row md:items-end md:justify-between">
          <div className="flex flex-col gap-4">
            <h1 className={h1}>
              <ScrambleIn text="Evidence" delay={200} triggered={entered} />
              <br />
              <ScrambleIn text="Never Lies" delay={500} triggered={entered} />
            </h1>
            <motion.p
              initial={{ y: 25, opacity: 0 }}
              animate={entered ? { y: 0, opacity: 1 } : {}}
              transition={{ duration: 0.9, ease: EASE, delay: 0.2 }}
              className="max-w-sm text-[13px] sm:text-[15px] text-white/60 leading-relaxed"
            >
              Built at the intersection of digital forensics and artificial intelligence. Forensics_Sufyan opens E01 evidence
              images, recovers deleted files, and turns every artifact into one explainable risk map.
            </motion.p>
            <motion.p
              initial={{ opacity: 0 }}
              animate={entered ? { opacity: 1 } : {}}
              transition={{ duration: 0.9, delay: 0.6 }}
              className="text-[12px] sm:text-[13px] text-white/45 tracking-wide"
            >
              <span className="ar" dir="rtl">{SUPERVISOR_AR}</span>
              <span className="mx-2 text-white/25">/</span>
              {SUPERVISOR_EN}
            </motion.p>
          </div>
          <h1 className={`${h1} text-left md:text-right`}>
            <ScrambleIn text="One" delay={700} triggered={entered} />
            <br />
            <ScrambleIn text="Image" delay={1000} triggered={entered} />
          </h1>
        </div>
      </motion.div>
    </section>
  );
}

/* ------------------------------------------------------------------ 2. Cinematic text */
function Cinematic() {
  const ref = useRef<HTMLElement>(null);
  const { scrollYProgress } = useScroll({ target: ref, offset: ["start end", "end start"] });
  const smooth = useSpring(scrollYProgress, { stiffness: 15, damping: 32, mass: 1.8 });
  const y = useTransform(smooth, [0, 1], [60, -120]);
  const opacity = useTransform(smooth, [0.3, 0.5], [0, 1]);
  const transform = useMotionTemplate`rotateX(24deg) translateY(${y}px) translateZ(15px)`;

  return (
    <section ref={ref} className="relative h-screen h-[100dvh] w-full overflow-hidden flex items-center justify-center">
      <BgVideo src={VIDEOS.second} />
      <div className="absolute top-0 left-0 right-0 h-[180px] z-10" style={{ background: "linear-gradient(#010103, transparent)" }} />
      <div className="relative z-20 max-w-5xl" style={{ perspective: 400 }}>
        <motion.p
          style={{ transform, opacity }}
          className="font-sans font-normal text-[22px] sm:text-[30px] md:text-[36px] lg:text-[42px] text-white leading-[1.35] tracking-[-0.02em] select-none px-6 sm:px-12 text-center"
        >
          A forensic lab built on the chain of custody. Forensics_Sufyan reads E01 evidence without ever writing to it. Every
          hash is verified, every deleted file is traced. It reconstructs what happened as a single timeline. Noise is filtered
          into explainable, court-ready findings.
        </motion.p>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ 3. Metrics */
const METRICS = [
  { v: "100%", l: "Read-only Analysis" },
  { v: "3×", l: "Hash Algorithms" },
  { v: "0B", l: "Evidence Sent to Cloud" },
];

function Metrics() {
  return (
    <section className="relative min-h-screen w-full overflow-hidden flex items-center justify-center">
      <BgVideo src={VIDEOS.metrics} />
      <div className="relative z-10 w-full max-w-6xl pt-32 pb-32 px-6">
        <motion.p
          initial={{ opacity: 0 }}
          whileInView={{ opacity: 1 }}
          viewport={{ once: true, amount: 0.3 }}
          transition={{ duration: 1.2 }}
          className="text-white/40 text-[13px] sm:text-[14px] tracking-[0.2em] uppercase mb-20 text-center"
        >
          Forensic Guarantees
        </motion.p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-16 md:gap-8 text-center">
          {METRICS.map((m, i) => (
            <motion.div
              key={m.l}
              initial={{ y: 30, opacity: 0 }}
              whileInView={{ y: 0, opacity: 1 }}
              viewport={{ once: true, amount: 0.3 }}
              transition={{ duration: 0.8, delay: i * 0.15 }}
            >
              <div className="text-white text-[clamp(48px,10vw,96px)] font-light tracking-[-0.04em] leading-none">{m.v}</div>
              <div className="text-white/40 text-[13px] sm:text-[15px] mt-4 tracking-wide">{m.l}</div>
            </motion.div>
          ))}
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ 4. Technology */
const TECH = [
  { t: "Hash Verification", d: "MD5, SHA-1 and SHA-256 recomputed and matched against the E01 container." },
  { t: "Deleted Recovery", d: "Unallocated entries and orphan files traced and restored through The Sleuth Kit." },
  { t: "Anomaly Detection", d: "An Isolation Forest scores every file and explains why it stands out." },
  { t: "Local Investigator", d: "An on-device LLM answers questions about the evidence. Nothing leaves the lab." },
];

function Technology() {
  return (
    <section className="relative h-screen h-[100dvh] w-full overflow-hidden">
      <BgVideo src={VIDEOS.tech} />
      <div className="relative z-10 h-full flex flex-col px-8 sm:px-12 md:px-16 py-12 sm:py-16">
        <div className="flex flex-col md:flex-row md:justify-between md:items-start gap-6 pt-12">
          <motion.h2
            initial={{ y: 40, opacity: 0 }}
            whileInView={{ y: 0, opacity: 1 }}
            viewport={{ once: true, amount: 0.3 }}
            transition={{ duration: 1.0 }}
            className="text-white font-light text-[clamp(36px,8vw,72px)] leading-[0.95] tracking-[-0.03em]"
          >
            Explainable
            <br />
            Intelligence
          </motion.h2>
          <motion.p
            initial={{ y: 20, opacity: 0 }}
            whileInView={{ y: 0, opacity: 1 }}
            viewport={{ once: true, amount: 0.3 }}
            transition={{ duration: 1.0, delay: 0.2 }}
            className="text-white/50 text-[13px] sm:text-[15px] leading-relaxed max-w-xs md:text-right md:pt-2"
          >
            The model learns what is normal inside each image. From there, every disguised, encrypted or deleted file is flagged,
            scored and explained.
          </motion.p>
        </div>
        <div className="flex-1" />
        <motion.div
          initial={{ opacity: 0 }}
          whileInView={{ opacity: 1 }}
          viewport={{ once: true, amount: 0.3 }}
          transition={{ duration: 1.0, delay: 0.3 }}
          className="grid grid-cols-2 md:grid-cols-4 gap-8 md:gap-6"
        >
          {TECH.map((x, i) => (
            <motion.div
              key={x.t}
              initial={{ y: 20, opacity: 0 }}
              whileInView={{ y: 0, opacity: 1 }}
              viewport={{ once: true }}
              transition={{ duration: 0.7, delay: i * 0.1 }}
            >
              <div className="text-white text-[14px] sm:text-[16px] font-normal mb-2">{x.t}</div>
              <div className="text-white/40 text-[12px] sm:text-[14px] leading-relaxed">{x.d}</div>
            </motion.div>
          ))}
        </motion.div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ 5. Architecture */
const LAYERS = [
  ["Layer 1", "Acquire"],
  ["Layer 2", "Analyze"],
  ["Layer 3", "Report"],
];

function Architecture() {
  return (
    <section className="min-h-screen w-full bg-black flex items-center justify-center">
      <div className="max-w-3xl px-6 py-32 text-center">
        <motion.div
          initial={{ y: 30, opacity: 0 }}
          whileInView={{ y: 0, opacity: 1 }}
          viewport={{ once: true, amount: 0.4 }}
          transition={{ duration: 1.0 }}
        >
          <p className="text-white/40 text-[13px] sm:text-[14px] tracking-[0.2em] uppercase mb-8">Architecture</p>
          <h2 className="text-white font-light text-[clamp(28px,6vw,56px)] leading-[1.15] tracking-[-0.02em] mb-10">
            Three layers. Zero tampering.
          </h2>
          <p className="text-white/45 text-[15px] sm:text-[17px] leading-relaxed max-w-xl mx-auto">
            The acquisition layer opens E01 segments read-only. The analysis layer walks every file system and scores each file.
            The report layer delivers a timeline and a printable case file.
          </p>
        </motion.div>
        <motion.div
          initial={{ opacity: 0 }}
          whileInView={{ opacity: 1 }}
          viewport={{ once: true, amount: 0.4 }}
          transition={{ duration: 1.2, delay: 0.4 }}
          className="mt-20 flex flex-col items-center gap-4"
        >
          {LAYERS.map(([a, b]) => (
            <div key={a} className="w-full max-w-md h-[72px] border border-white/10 rounded-lg flex items-center justify-between px-6">
              <span className="text-white/30 text-[12px] tracking-[0.15em] uppercase">{a}</span>
              <span className="text-white text-[16px] sm:text-[18px] font-light">{b}</span>
            </div>
          ))}
        </motion.div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ 6. Team / supervision */
function Team({ onLaunch }: { onLaunch: () => void }) {
  return (
    <section id="team" className="w-full bg-black border-t border-white/10">
      <div className="max-w-5xl mx-auto px-6 py-28 grid md:grid-cols-2 gap-14 items-center">
        <motion.div initial={{ y: 30, opacity: 0 }} whileInView={{ y: 0, opacity: 1 }} viewport={{ once: true, amount: 0.4 }} transition={{ duration: 1.0 }}>
          <p className="text-white/40 text-[13px] tracking-[0.2em] uppercase mb-6">Digital Forensics Course Project</p>
          <h2 className="text-white font-light text-[clamp(28px,5vw,48px)] leading-[1.1] tracking-[-0.02em]">Forensics_Sufyan</h2>
          <button
            onClick={onLaunch}
            className="mt-10 h-12 px-6 rounded-full bg-white text-black font-bold text-[15px] inline-flex items-center gap-2 hover:bg-[#e2e2e6] transition-colors"
          >
            <i className="bi bi-fingerprint" /> Open the Lab
          </button>
        </motion.div>
        <motion.div
          initial={{ y: 30, opacity: 0 }}
          whileInView={{ y: 0, opacity: 1 }}
          viewport={{ once: true, amount: 0.4 }}
          transition={{ duration: 1.0, delay: 0.2 }}
          className="border border-white/10 rounded-2xl p-8 bg-white/[0.03]"
        >
          <p className="text-white/30 text-[12px] tracking-[0.15em] uppercase">Supervisor</p>
          <p className="ar text-white text-[28px] sm:text-[34px] font-light mt-3" dir="rtl">
            أ. إبراهيم شريف
          </p>
          <p className="text-white/50 text-[14px] mt-1">Mr. Ibrahim Sharif</p>
          <div className="h-px bg-white/10 my-6" />
          <p className="ar text-white/60 text-[15px] leading-relaxed" dir="rtl">{SUPERVISOR_AR}</p>
        </motion.div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ Footer */
function Footer() {
  return (
    <footer className="bg-black overflow-hidden flex flex-col md:flex-row min-h-[400px]">
      <div className="relative w-full md:w-1/2 h-[300px] md:h-auto">
        <BgVideo src={VIDEOS.footer} />
      </div>
      <div className="w-full md:w-1/2 flex flex-col justify-between p-10 sm:p-16">
        <div>
          <div className="flex items-center gap-2.5 mb-8">
            <Logo className="text-white/70" size={18} />
            <span className="text-[15px] font-medium text-white/70 tracking-tight">Forensics_Sufyan</span>
          </div>
          <p className="text-white/40 text-[14px] sm:text-[15px] leading-relaxed max-w-sm">
            The next evolution of evidence analysis. Built for investigators who refuse to let a single deleted byte go unseen.
          </p>
          <p className="text-white/40 text-[13px] mt-6">
            <span className="ar" dir="rtl">{SUPERVISOR_AR}</span>
          </p>
        </div>
        <p className="text-white/25 text-[12px] mt-12">© 2026 Forensics_Sufyan. Digital Forensics course project.</p>
      </div>
    </footer>
  );
}

export default function Landing({ onLaunch }: { onLaunch: () => void }) {
  const [entered, setEntered] = useState(false);

  useEffect(() => {
    const t = window.setTimeout(() => setEntered(true), 800);
    const lenis = new Lenis();
    let raf = 0;
    const loop = (time: number) => {
      lenis.raf(time);
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => {
      window.clearTimeout(t);
      cancelAnimationFrame(raf);
      lenis.destroy();
    };
  }, []);

  return (
    <div style={{ fontFamily: '"Space Mono", monospace' }}>
      <Navbar visible={entered} onLaunch={onLaunch} />
      <Hero entered={entered} />
      <Cinematic />
      <Metrics />
      <Technology />
      <Architecture />
      <Team onLaunch={onLaunch} />
      <Footer />
    </div>
  );
}

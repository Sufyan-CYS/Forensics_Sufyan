import { motion } from "framer-motion";
import { useEffect, useRef, useState } from "react";
import { api, fmtBytes, type Job } from "./api";
import { Card } from "./ui";

const STAGES: Record<string, string> = { start: "Starting", hash: "Verifying hashes", walk: "Walking file systems" };

export default function NewAnalysis({ onDone }: { onDone: (caseName: string) => void }) {
  const [images, setImages] = useState<{ path: string; name: string; size: number }[]>([]);
  const [path, setPath] = useState("");
  const [verify, setVerify] = useState(true);
  const [job, setJob] = useState<Job | null>(null);
  const [err, setErr] = useState("");
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.images().then((l) => {
      setImages(l);
      if (l.length && !path) setPath(l[0].path);
    }).catch((e) => setErr(String(e.message ?? e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!job || job.state !== "running") return;
    const id = window.setInterval(async () => {
      const j = await api.job(job.id);
      setJob(j);
      if (j.state === "done" && j.case) {
        window.clearInterval(id);
        window.setTimeout(() => onDone(j.case!), 900);
      }
      if (j.state === "error") window.clearInterval(id);
    }, 600);
    return () => window.clearInterval(id);
  }, [job?.id, job?.state]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [job?.logs.length]);

  const start = async () => {
    setErr("");
    try {
      setJob(await api.analyze(path, verify));
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };

  const running = job?.state === "running";

  return (
    <div className="max-w-4xl mx-auto w-full">
      <motion.div initial={{ y: 30, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ duration: 0.9 }} className="mb-10">
        <p className="text-white/40 text-[13px] tracking-[0.2em] uppercase mb-5">New Investigation</p>
        <h1 className="text-white font-light text-[clamp(32px,6vw,64px)] leading-[0.95] tracking-[-0.03em]">
          Load an
          <br />
          evidence image
        </h1>
      </motion.div>

      <Card title="Evidence">
        {images.length > 0 && (
          <div className="flex flex-col gap-2 mb-5">
            {images.map((im) => (
              <button
                key={im.path}
                onClick={() => setPath(im.path)}
                className={`flex items-center justify-between gap-4 text-left rounded-xl px-4 h-14 border transition-colors ${path === im.path ? "border-white/60 bg-white/[0.08]" : "border-white/10 hover:border-white/30"}`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <i className="bi bi-device-hdd text-white/60" />
                  <span className="truncate text-[14px]">{im.name}</span>
                </span>
                <span className="text-white/40 text-[12px] shrink-0">{fmtBytes(im.size)}</span>
              </button>
            ))}
          </div>
        )}
        <label className="text-white/40 text-[12px]">Image path (E01, Ex01, dd, raw)</label>
        <input
          value={path}
          onChange={(e) => setPath(e.target.value)}
          placeholder="C:\\cases\\disk.E01"
          dir="ltr"
          className="mt-2 w-full h-12 rounded-xl bg-black border border-white/15 focus:border-white/50 outline-none px-4 text-[14px]"
        />
        <p className="text-white/30 text-[12px] mt-2">
          Tip: put your E01 inside the <span className="text-white/60">Image</span> folder next to the project and it appears above.
        </p>
        <div className="flex flex-wrap items-center justify-between gap-4 mt-6">
          <label className="flex items-center gap-3 text-[13px] text-white/70 cursor-pointer select-none">
            <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} className="accent-white w-4 h-4" />
            Verify integrity (MD5 / SHA-1 / SHA-256)
          </label>
          <motion.button
            whileHover={{ scale: 1.03 }}
            whileTap={{ scale: 0.97 }}
            disabled={!path || running}
            onClick={start}
            className="h-12 px-7 rounded-full bg-white text-black font-bold text-[14px] disabled:opacity-30 flex items-center gap-2"
          >
            <i className="bi bi-play-fill" /> {running ? "Analyzing…" : "Start Analysis"}
          </motion.button>
        </div>
        {err && <p className="text-[#ff7b74] text-[13px] mt-4">{err}</p>}
      </Card>

      {job && (
        <Card title="Progress" className="mt-6" right={<span className="text-[12px] text-white/50">{job.state === "running" ? STAGES[job.stage] ?? job.stage : job.state === "done" ? "Complete" : "Failed"}</span>}>
          <div className="h-1.5 rounded-full bg-white/10 overflow-hidden mb-5">
            <motion.div
              className={`h-full ${job.state === "error" ? "bg-[#ff5a52]" : "bg-white"}`}
              animate={{ width: `${job.state === "done" ? 100 : Math.max(4, job.progress * 100)}%` }}
              transition={{ duration: 0.4 }}
            />
          </div>
          <div ref={logRef} data-lenis-prevent className="thin-scroll max-h-72 overflow-auto bg-black rounded-xl border border-white/10 p-4 text-[12.5px] leading-7">
            {job.logs.map((l, i) => (
              <div key={i} className="flex gap-4">
                <span className="text-white/25 tabular-nums w-12 shrink-0">{l.t.toFixed(1)}s</span>
                <span dir="auto" className="ar text-white/75 break-all">{l.msg}</span>
              </div>
            ))}
            {running && <div className="text-white/40 animate-pulse">▍</div>}
          </div>
          {job.error && <p className="text-[#ff7b74] text-[13px] mt-4 break-all">{job.error}</p>}
        </Card>
      )}
    </div>
  );
}

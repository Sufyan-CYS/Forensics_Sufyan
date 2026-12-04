import { AnimatePresence, motion } from "framer-motion";
import { useCallback, useEffect, useState } from "react";
import FullscreenButton from "../components/FullscreenButton";
import Logo from "../components/Logo";
import { api, type Any, type CaseSummary } from "./api";
import FileExplorer from "./FileExplorer";
import NewAnalysis from "./NewAnalysis";
import { Spinner } from "./ui";
import { Assistant, BrowserView, ImagesView, Integrity, Overview, ReportView, SystemView, TimelineView } from "./Views";

const VIEWS = [
  { id: "overview", label: "Overview", icon: "bi-grid-1x2" },
  { id: "integrity", label: "Integrity", icon: "bi-shield-check" },
  { id: "alerts", label: "AI Alerts", icon: "bi-stars" },
  { id: "files", label: "Files", icon: "bi-folder2" },
  { id: "deleted", label: "Deleted", icon: "bi-trash3" },
  { id: "system", label: "System", icon: "bi-pc-display" },
  { id: "browser", label: "Browser", icon: "bi-globe2" },
  { id: "images", label: "Pictures", icon: "bi-images" },
  { id: "timeline", label: "Timeline", icon: "bi-clock-history" },
  { id: "assistant", label: "Assistant", icon: "bi-chat-square-text" },
  { id: "report", label: "Report", icon: "bi-file-earmark-text" },
];

function parseHash() {
  const [, , caseName, view] = window.location.hash.split("/"); // #/lab/<case>/<view>
  return { caseName: caseName ? decodeURIComponent(caseName) : "", view: view || "overview" };
}

export default function Lab({ onHome }: { onHome: () => void }) {
  const [{ caseName, view }, setRoute] = useState(parseHash);
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [data, setData] = useState<Any>(null);
  const [err, setErr] = useState("");
  const [menu, setMenu] = useState(false);

  const nav = useCallback((c: string, v = "overview") => {
    window.location.hash = c ? `#/lab/${encodeURIComponent(c)}/${v}` : "#/lab";
    setMenu(false);
  }, []);

  useEffect(() => {
    const on = () => setRoute(parseHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);

  const loadCases = useCallback(() => api.cases().then(setCases).catch((e) => setErr(String(e.message))), []);
  useEffect(() => {
    loadCases();
  }, [loadCases, caseName]);

  useEffect(() => {
    setData(null);
    if (caseName) api.case(caseName).then(setData).catch((e) => setErr(String(e.message)));
  }, [caseName]);

  const sidebar = (
    <div className="flex flex-col h-full">
      <button onClick={onHome} className="flex items-center gap-2.5 h-12 px-4 rounded-[14px] bg-white/10 hover:bg-white/15 transition-colors">
        <Logo size={18} className="text-white" />
        <span className="text-[15px] font-medium tracking-tight">Forensics_Sufyan</span>
      </button>
      <button
        onClick={() => nav("")}
        className={`mt-5 h-11 rounded-[12px] flex items-center gap-2 px-4 text-[13px] font-bold transition-colors ${!caseName ? "bg-white text-black" : "bg-white/[0.06] hover:bg-white/15"}`}
      >
        <i className="bi bi-plus-lg" /> New analysis
      </button>
      <p className="text-white/30 text-[11px] tracking-[0.2em] uppercase mt-8 mb-3 px-1">Cases</p>
      <div className="flex flex-col gap-1.5 overflow-auto thin-scroll flex-1 -mx-1 px-1" data-lenis-prevent>
        {!cases.length && <p className="text-white/25 text-[12px] px-1">No cases yet.</p>}
        {cases.map((c) => (
          <button
            key={c.name}
            onClick={() => nav(c.name)}
            className={`text-left rounded-[12px] px-3.5 py-3 transition-colors ${c.name === caseName ? "bg-white/[0.12]" : "hover:bg-white/[0.06]"}`}
          >
            <div className="text-[13px] truncate">{c.image}</div>
            <div className="flex items-center justify-between text-[11px] text-white/35 mt-1">
              <span>{c.analyzed_at?.replace("T", " ").slice(0, 16)}</span>
              {c.counts.high_risk > 0 && <span className="text-[#ff7b74]">{c.counts.high_risk} high</span>}
            </div>
          </button>
        ))}
      </div>
      <div className="pt-5 mt-4 border-t border-white/10 text-[11px] text-white/35 leading-6">
        <div className="ar" dir="rtl">إشراف أ. إبراهيم شريف</div>
        <div>Digital Forensics · 2026</div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-black text-white flex" style={{ fontFamily: '"Space Mono", "IBM Plex Sans Arabic", monospace' }}>
      <div className="fixed inset-0 pointer-events-none opacity-[0.04]" style={{ backgroundImage: "radial-gradient(#ffffff 1px, transparent 1px)", backgroundSize: "24px 24px" }} />

      <aside className="hidden lg:block w-[280px] shrink-0 border-r border-white/10 p-5 h-screen sticky top-0">{sidebar}</aside>

      <AnimatePresence>
        {menu && (
          <>
            <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMenu(false)} className="lg:hidden fixed inset-0 bg-black/70 z-40" />
            <motion.aside initial={{ x: "-100%" }} animate={{ x: 0 }} exit={{ x: "-100%" }} transition={{ type: "spring", stiffness: 350, damping: 34 }} className="lg:hidden fixed top-0 left-0 bottom-0 w-[280px] bg-[#070708] border-r border-white/10 p-5 z-50">
              {sidebar}
            </motion.aside>
          </>
        )}
      </AnimatePresence>

      <main className="relative flex-1 min-w-0 px-4 sm:px-8 py-6 sm:py-8">
        <div className="lg:hidden flex items-center justify-between mb-6">
          <button onClick={() => setMenu(true)} className="h-10 w-10 rounded-[11px] bg-white/10 flex items-center justify-center" aria-label="menu">
            <i className="bi bi-list text-[18px]" />
          </button>
          <span className="flex items-center gap-2 text-[14px]"><Logo size={15} /> Forensics_Sufyan</span>
          <FullscreenButton small />
        </div>
        <div className="hidden lg:block absolute top-6 right-8 z-40">
          <FullscreenButton small />
        </div>

        {err && <p className="text-[#ff7b74] text-[13px] mb-4">{err} — is the backend running on port 8000?</p>}

        {!caseName ? (
          <NewAnalysis onDone={(c) => nav(c)} />
        ) : !data ? (
          <Spinner label="Loading case…" />
        ) : (
          <>
            <motion.div initial={{ y: 20, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ duration: 0.7 }} className="mb-6">
              <p className="text-white/40 text-[12px] tracking-[0.2em] uppercase mb-3">Case file</p>
              <h1 className="font-light text-[clamp(26px,4.5vw,48px)] leading-[1] tracking-[-0.03em] break-all">{data.findings.image.path.split(/[\\/]/).pop()}</h1>
              <p className="text-white/35 text-[12px] mt-3">
                {data.findings.image.kind} · analyzed {data.findings.analyzed_at?.replace("T", " ")} · {data.findings.analysis_seconds}s
              </p>
            </motion.div>
            <div className="sticky top-0 z-30 -mx-4 sm:-mx-8 px-4 sm:px-8 py-3 bg-black/80 backdrop-blur-md border-b border-white/[0.06] mb-6">
              <div className="flex gap-1.5 overflow-x-auto thin-scroll pb-1" data-lenis-prevent>
                {VIEWS.map((v) => (
                  <button
                    key={v.id}
                    onClick={() => nav(caseName, v.id)}
                    className={`h-9 px-3.5 rounded-[11px] text-[12.5px] whitespace-nowrap flex items-center gap-2 transition-colors ${view === v.id ? "bg-white text-black font-bold" : "text-white/60 hover:text-white hover:bg-white/10"}`}
                  >
                    <i className={`bi ${v.icon}`} />
                    {v.label}
                    {v.id === "alerts" && data.findings.counts.suspicious > 0 && (
                      <span className={`text-[10px] px-1.5 rounded-full ${view === v.id ? "bg-black text-white" : "bg-[#ff5a52] text-white"}`}>{data.findings.counts.suspicious}</span>
                    )}
                  </button>
                ))}
              </div>
            </div>
            <motion.div key={view} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
              {view === "overview" && <Overview c={data} onOpen={(v) => nav(caseName, v)} />}
              {view === "integrity" && <Integrity c={data} />}
              {view === "alerts" && (
                <>
                  <p className="ar text-white/45 text-[13px] mb-4" dir="rtl">
                    كل ملف يأخذ درجة 0–100 من دمج قواعد خبيرة قابلة للتفسير مع نموذج Isolation Forest لكشف الملفات الشاذة. اضغط على أي ملف لرؤية السبب والمعاينة.
                  </p>
                  <FileExplorer caseName={caseName} fixed={{ min_risk: 40 }} />
                </>
              )}
              {view === "files" && <FileExplorer caseName={caseName} sort="path" />}
              {view === "deleted" && <FileExplorer caseName={caseName} fixed={{ deleted: true }} />}
              {view === "system" && <SystemView c={data} />}
              {view === "browser" && <BrowserView c={data} />}
              {view === "images" && <ImagesView c={data} />}
              {view === "timeline" && <TimelineView c={data} />}
              {view === "assistant" && <Assistant c={data} />}
              {view === "report" && <ReportView c={data} />}
            </motion.div>
          </>
        )}
      </main>
    </div>
  );
}

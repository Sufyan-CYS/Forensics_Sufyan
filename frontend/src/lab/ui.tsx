import { motion } from "framer-motion";
import type { ReactNode } from "react";

export function Card({ children, className = "", title, right }: { children: ReactNode; className?: string; title?: string; right?: ReactNode }) {
  return (
    <motion.div
      initial={{ y: 14, opacity: 0 }}
      animate={{ y: 0, opacity: 1 }}
      transition={{ duration: 0.5, ease: [0.215, 0.61, 0.355, 1] }}
      className={`border border-white/10 rounded-2xl bg-white/[0.03] p-5 sm:p-6 ${className}`}
    >
      {(title || right) && (
        <div className="flex items-center justify-between gap-4 mb-4">
          {title && <h3 className="text-white/40 text-[12px] tracking-[0.2em] uppercase">{title}</h3>}
          {right}
        </div>
      )}
      {children}
    </motion.div>
  );
}

export function Stat({ value, label, tone = "white", delay = 0 }: { value: ReactNode; label: string; tone?: "white" | "red" | "amber"; delay?: number }) {
  const c = tone === "red" ? "text-[#ff5a52]" : tone === "amber" ? "text-[#f5b14c]" : "text-white";
  return (
    <motion.div
      initial={{ y: 20, opacity: 0 }}
      animate={{ y: 0, opacity: 1 }}
      transition={{ duration: 0.7, delay }}
      className="border border-white/10 rounded-2xl p-5 bg-white/[0.03]"
    >
      <div className={`${c} text-[clamp(28px,4vw,44px)] font-light tracking-[-0.04em] leading-none`}>{value}</div>
      <div className="text-white/40 text-[12px] mt-3 tracking-wide">{label}</div>
    </motion.div>
  );
}

export function RiskBadge({ risk }: { risk: number }) {
  const [bg, fg] = risk >= 70 ? ["bg-[#ff5a52]/15", "text-[#ff7b74]"] : risk >= 40 ? ["bg-[#f5b14c]/15", "text-[#f5b14c]"] : risk > 0 ? ["bg-white/10", "text-white/60"] : ["bg-white/5", "text-white/30"];
  return (
    <span className={`inline-flex items-center gap-2 ${bg} ${fg} rounded-full px-2.5 h-6 text-[12px] font-bold tabular-nums`}>
      <span className="w-10 h-1 rounded-full bg-white/10 overflow-hidden">
        <span className="block h-full bg-current" style={{ width: `${risk}%` }} />
      </span>
      {risk}
    </span>
  );
}

export function Pill({ active, children, onClick }: { active?: boolean; children: ReactNode; onClick?: () => void }) {
  return (
    <button
      onClick={onClick}
      className={`h-9 px-4 rounded-[11px] text-[13px] whitespace-nowrap transition-colors ${active ? "bg-white text-black font-bold" : "bg-white/[0.06] text-white/70 hover:bg-white/15 hover:text-white"}`}
    >
      {children}
    </button>
  );
}

export function Table({ cols, rows, onRow, empty = "Nothing found.", maxH = "60vh" }: {
  cols: { key: string; label: string; render?: (r: any) => ReactNode; className?: string }[]; // eslint-disable-line @typescript-eslint/no-explicit-any
  rows: any[]; // eslint-disable-line @typescript-eslint/no-explicit-any
  onRow?: (r: any) => void; // eslint-disable-line @typescript-eslint/no-explicit-any
  empty?: string;
  maxH?: string;
}) {
  if (!rows?.length) return <p className="text-white/35 text-[13px] py-6">{empty}</p>;
  return (
    <div className="overflow-auto thin-scroll rounded-xl border border-white/10" style={{ maxHeight: maxH }} data-lenis-prevent>
      <table className="w-full text-[12.5px] border-collapse">
        <thead className="sticky top-0 bg-[#0b0b0d] z-10">
          <tr>
            {cols.map((c) => (
              <th key={c.key} className="text-left font-normal text-white/40 tracking-wide px-3 py-2.5 border-b border-white/10 whitespace-nowrap">
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} onClick={() => onRow?.(r)} className={`border-b border-white/[0.05] ${onRow ? "cursor-pointer hover:bg-white/[0.05]" : ""}`}>
              {cols.map((c) => (
                <td key={c.key} className={`px-3 py-2 align-top text-white/80 ${c.className ?? ""}`}>
                  {c.render ? c.render(r) : r[c.key] == null || r[c.key] === "" ? <span className="text-white/20">—</span> : String(r[c.key])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Bars({ data, color = "#fff" }: { data: { label: string; value: number }[]; color?: string }) {
  const max = Math.max(1, ...data.map((d) => d.value));
  return (
    <div className="flex flex-col gap-2.5">
      {data.map((d, i) => (
        <div key={d.label} className="grid grid-cols-[minmax(90px,170px)_1fr_48px] items-center gap-3 text-[12.5px]">
          <span className="text-white/60 truncate" title={d.label}>{d.label}</span>
          <div className="h-2 rounded-full bg-white/[0.06] overflow-hidden">
            <motion.div initial={{ width: 0 }} animate={{ width: `${(d.value / max) * 100}%` }} transition={{ duration: 0.9, delay: i * 0.05 }} className="h-full rounded-full" style={{ background: color }} />
          </div>
          <span className="text-white/50 text-right tabular-nums">{d.value.toLocaleString()}</span>
        </div>
      ))}
    </div>
  );
}

export function Arabic({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div dir="rtl" className={`ar text-right ${className}`}>
      {children}
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 text-white/50 text-[13px] py-8">
      <span className="w-4 h-4 rounded-full border-2 border-white/20 border-t-white animate-spin" />
      {label ?? "Loading…"}
    </div>
  );
}

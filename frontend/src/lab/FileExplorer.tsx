import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useState } from "react";
import { api, fmtBytes, fmtTime, type FileRow } from "./api";
import { Arabic, RiskBadge, Spinner, Table } from "./ui";

type Filters = { q?: string; deleted?: boolean; min_risk?: number; mismatch?: boolean; signature?: string };

export function FileDrawer({ caseName, file, onClose }: { caseName: string; file: FileRow | null; onClose: () => void }) {
  const [pv, setPv] = useState<{ kind: string; text?: string } | null>(null);

  useEffect(() => {
    setPv(null);
    if (!file || file.inode == null) return;
    api.preview(caseName, file.partition, file.inode).then(setPv).catch((e) => setPv({ kind: "none", text: String(e.message) }));
  }, [caseName, file]);

  return (
    <AnimatePresence>
      {file && (
        <>
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose} className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40" />
          <motion.aside
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", stiffness: 350, damping: 34 }}
            data-lenis-prevent
            className="fixed top-0 right-0 bottom-0 w-full sm:w-[560px] bg-[#070708] border-l border-white/10 z-50 overflow-auto thin-scroll p-6 sm:p-8"
          >
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="text-white/40 text-[12px] tracking-[0.2em] uppercase mb-2">{file.deleted ? "Deleted file" : "File"}</p>
                <h2 className="text-[20px] break-all leading-snug">{file.name}</h2>
                <p className="text-white/40 text-[12px] break-all mt-1">{file.path}</p>
              </div>
              <button onClick={onClose} className="w-9 h-9 shrink-0 rounded-[11px] bg-white/10 hover:bg-white/20 flex items-center justify-center" aria-label="close">
                <i className="bi bi-x-lg" />
              </button>
            </div>

            <div className="flex items-center gap-3 mt-5">
              <RiskBadge risk={file.risk} />
              {file.deleted && <span className="text-[12px] px-2.5 h-6 inline-flex items-center rounded-full bg-[#ff5a52]/15 text-[#ff7b74]">deleted</span>}
              {file.ext_mismatch && <span className="text-[12px] px-2.5 h-6 inline-flex items-center rounded-full bg-[#f5b14c]/15 text-[#f5b14c]">extension mismatch</span>}
            </div>

            {file.reasons && (
              <div className="mt-5 border border-[#f5b14c]/25 bg-[#f5b14c]/[0.06] rounded-xl p-4">
                <p className="text-[#f5b14c]/80 text-[11px] tracking-[0.2em] uppercase mb-2">Why it was flagged</p>
                <Arabic className="text-[14px] text-white/85 leading-7">
                  {file.reasons.split(" • ").map((r) => (
                    <div key={r}>• {r}</div>
                  ))}
                </Arabic>
              </div>
            )}

            <dl className="grid grid-cols-[120px_1fr] gap-y-2 text-[12.5px] mt-6">
              {[
                ["Size", fmtBytes(file.size)],
                ["Real type", file.signature ?? "Unknown"],
                ["Entropy", file.entropy != null ? `${file.entropy} / 8` : "—"],
                ["Modified", fmtTime(file.mtime)],
                ["Created", fmtTime(file.crtime)],
                ["Accessed", fmtTime(file.atime)],
                ["MD5", file.md5 ?? "—"],
                ["Partition", file.partition],
                ["Inode", String(file.inode ?? "—")],
              ].map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-white/40">{k}</dt>
                  <dd className="text-white/80 break-all">{v}</dd>
                </div>
              ))}
            </dl>

            {file.inode != null && file.recoverable !== false && (
              <a
                href={api.fileUrl(caseName, file.partition, file.inode, true)}
                className="mt-6 h-11 px-6 rounded-full bg-white text-black font-bold text-[13px] inline-flex items-center gap-2 hover:bg-[#e2e2e6]"
              >
                <i className="bi bi-download" /> Export file
              </a>
            )}

            <p className="text-white/40 text-[12px] tracking-[0.2em] uppercase mt-8 mb-3">Preview</p>
            {!pv ? (
              <Spinner />
            ) : pv.kind === "image" && file.inode != null ? (
              <img src={api.fileUrl(caseName, file.partition, file.inode)} alt={file.name} className="rounded-xl border border-white/10 max-h-[420px] object-contain bg-white/5" />
            ) : (
              <pre dir="auto" className="ar bg-black border border-white/10 rounded-xl p-4 text-[12px] leading-6 whitespace-pre-wrap break-all text-white/75 max-h-[420px] overflow-auto thin-scroll">
                {pv.text || "(empty)"}
              </pre>
            )}
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

export default function FileExplorer({ caseName, fixed, showFilters = true, sort = "risk" }: { caseName: string; fixed?: Filters; showFilters?: boolean; sort?: string }) {
  const [q, setQ] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const [data, setData] = useState<{ total: number; rows: FileRow[] } | null>(null);
  const [sel, setSel] = useState<FileRow | null>(null);
  const [limit, setLimit] = useState(300);

  useEffect(() => {
    const t = window.setTimeout(() => {
      api
        .files(caseName, { sort, limit, ...(q ? { q } : {}), ...(mismatch ? { mismatch: true } : {}), ...(fixed ?? {}) } as Record<string, string | number | boolean>)
        .then(setData);
    }, 250);
    return () => window.clearTimeout(t);
  }, [caseName, q, mismatch, limit, sort, JSON.stringify(fixed)]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div>
      {showFilters && (
        <div className="flex flex-wrap items-center gap-3 mb-4">
          <div className="flex-1 min-w-[220px] relative">
            <i className="bi bi-search absolute left-4 top-1/2 -translate-y-1/2 text-white/30 text-[13px]" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search path…"
              className="w-full h-11 rounded-xl bg-black border border-white/15 focus:border-white/50 outline-none pl-10 pr-4 text-[13px]"
            />
          </div>
          <label className="flex items-center gap-2 text-[12.5px] text-white/60 cursor-pointer select-none">
            <input type="checkbox" checked={mismatch} onChange={(e) => setMismatch(e.target.checked)} className="accent-white" />
            Extension ≠ content
          </label>
        </div>
      )}
      {!data ? (
        <Spinner />
      ) : (
        <>
          <p className="text-white/40 text-[12px] mb-3">
            {data.total.toLocaleString()} files {data.total > data.rows.length && `· showing ${data.rows.length}`}
          </p>
          <Table
            onRow={setSel}
            rows={data.rows}
            cols={[
              { key: "risk", label: "Risk", render: (r) => <RiskBadge risk={r.risk} /> },
              {
                key: "path",
                label: "Path",
                className: "break-all min-w-[260px]",
                render: (r) => (
                  <span className="flex items-start gap-2">
                    {r.deleted && <i className="bi bi-trash3 text-[#ff7b74] text-[11px] mt-0.5" title="deleted" />}
                    <span>{r.path}</span>
                  </span>
                ),
              },
              { key: "signature", label: "Real type", className: "whitespace-nowrap" },
              { key: "size", label: "Size", className: "whitespace-nowrap", render: (r) => fmtBytes(r.size) },
              { key: "mtime", label: "Modified", className: "whitespace-nowrap", render: (r) => fmtTime(r.mtime) },
            ]}
          />
          {data.total > data.rows.length && (
            <button onClick={() => setLimit((l) => l + 500)} className="mt-4 h-10 px-5 rounded-full bg-white/10 hover:bg-white/20 text-[13px]">
              Load more
            </button>
          )}
        </>
      )}
      <FileDrawer caseName={caseName} file={sel} onClose={() => setSel(null)} />
    </div>
  );
}

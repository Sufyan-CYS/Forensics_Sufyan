import { motion } from "framer-motion";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, fmtBytes, type Any, type FileRow } from "./api";
import { FileDrawer } from "./FileExplorer";
import { Arabic, Bars, Card, Pill, RiskBadge, Spinner, Stat, Table } from "./ui";

/* ------------------------------------------------------------------ Overview */
export function Overview({ c, onOpen }: { c: Any; onOpen: (view: string) => void }) {
  const F = c.findings;
  const n = F.counts;
  const risk = c.charts.risk;
  const total = Object.values(risk as Record<string, number>).reduce((a, b) => a + b, 0) || 1;
  const segs = [
    ["high", "#ff5a52", "High"],
    ["medium", "#f5b14c", "Medium"],
    ["low", "#9b9ba3", "Low"],
    ["clean", "#2a2a2e", "Clean"],
  ] as const;
  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        <Stat value={n.files.toLocaleString()} label="Files scanned" />
        <Stat value={n.deleted.toLocaleString()} label={`Deleted · ${n.deleted_recoverable} recoverable`} delay={0.05} />
        <Stat value={n.suspicious} label="Suspicious" tone="amber" delay={0.1} />
        <Stat value={n.high_risk} label="High risk" tone="red" delay={0.15} />
        <Stat value={n.disguised_exec} label="Disguised programs" tone={n.disguised_exec ? "red" : "white"} delay={0.2} />
        <Stat value={F.usb.length} label="USB devices" delay={0.25} />
      </div>

      <Card title="AI case summary" right={<span className="text-[11px] text-white/30">auto-generated</span>}>
        <Arabic className="text-[15px] sm:text-[16px] leading-8 text-white/85 whitespace-pre-line">{F.narrative}</Arabic>
      </Card>

      <div className="grid lg:grid-cols-2 gap-6">
        <Card title="Risk distribution">
          <div className="flex h-3 rounded-full overflow-hidden bg-white/5 mb-5">
            {segs.map(([k, col]) => (
              <motion.div key={k} initial={{ width: 0 }} animate={{ width: `${(risk[k] / total) * 100}%` }} transition={{ duration: 1 }} style={{ background: col }} />
            ))}
          </div>
          <div className="grid grid-cols-4 gap-3">
            {segs.map(([k, col, label]) => (
              <div key={k}>
                <div className="flex items-center gap-2 text-white/40 text-[12px]">
                  <span className="w-2 h-2 rounded-full" style={{ background: col === "#2a2a2e" ? "#555" : col }} />
                  {label}
                </div>
                <div className="text-[22px] font-light mt-1">{risk[k]}</div>
              </div>
            ))}
          </div>
        </Card>
        <Card title="Real file types (by content)">
          <Bars data={c.charts.signatures} />
        </Card>
      </div>

      <Card title="Most dangerous files" right={<button onClick={() => onOpen("alerts")} className="text-[12px] text-white/50 hover:text-white">View all →</button>}>
        <TopSuspicious caseName={c.name} rows={F.top_suspicious.slice(0, 8)} />
      </Card>
    </div>
  );
}

function TopSuspicious({ caseName, rows }: { caseName: string; rows: Any[] }) {
  const [sel, setSel] = useState<FileRow | null>(null);
  const open = async (path: string) => {
    const r = await api.files(caseName, { q: path, limit: 5 });
    setSel(r.rows.find((x) => x.path === path) ?? r.rows[0] ?? null);
  };
  return (
    <>
      <Table
        onRow={(r) => open(r.path)}
        rows={rows}
        empty="No suspicious files. The image looks clean."
        cols={[
          { key: "risk", label: "Risk", render: (r) => <RiskBadge risk={r.risk} /> },
          { key: "path", label: "Path", className: "break-all", render: (r) => <>{r.deleted && <i className="bi bi-trash3 text-[#ff7b74] text-[11px] mr-2" />}{r.path}</> },
          { key: "reasons", label: "Main reason", render: (r) => <Arabic className="text-[12.5px] text-white/60">{(r.reasons || "").split(" • ")[0]}</Arabic> },
        ]}
      />
      <FileDrawer caseName={caseName} file={sel} onClose={() => setSel(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ Integrity */
export function Integrity({ c }: { c: Any }) {
  const img = c.findings.image;
  const integ = img.integrity || {};
  const cmp = Object.entries(integ.comparison || {}) as [string, Any][];
  const ok = cmp.length > 0 && cmp.every(([, v]) => v.match);
  return (
    <div className="flex flex-col gap-6">
      <motion.div
        initial={{ scale: 0.97, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        className={`rounded-2xl p-6 sm:p-8 border ${cmp.length ? (ok ? "border-[#3ecf8e]/30 bg-[#3ecf8e]/[0.06]" : "border-[#ff5a52]/40 bg-[#ff5a52]/[0.07]") : "border-white/10 bg-white/[0.03]"}`}
      >
        <div className="flex items-center gap-4">
          <i className={`bi ${cmp.length ? (ok ? "bi-shield-check text-[#3ecf8e]" : "bi-shield-exclamation text-[#ff5a52]") : "bi-shield text-white/50"} text-[34px]`} />
          <div>
            <div className="text-[clamp(18px,3vw,26px)] font-light">
              {cmp.length ? (ok ? "Evidence integrity verified" : "Hash mismatch — evidence may be altered") : integ.computed ? "No stored hash in this image" : "Integrity not checked"}
            </div>
            <Arabic className="text-white/50 text-[13px] mt-1 !text-left" >
              {cmp.length ? (ok ? "البصمة المحسوبة مطابقة للبصمة المخزّنة داخل ملف E01 — الدليل لم يتغير" : "البصمة غير مطابقة — يجب التحقق من مصدر الدليل") : "تم حساب البصمات لتوثيقها في سلسلة الحيازة"}
            </Arabic>
          </div>
        </div>
      </motion.div>

      <Card title="Hashes">
        <Table
          rows={cmp.length ? cmp.map(([k, v]) => ({ algo: k, stored: v.stored, computed: v.computed, match: v.match })) : Object.entries(integ.computed || {}).map(([k, v]) => ({ algo: k, stored: null, computed: v }))}
          cols={[
            { key: "algo", label: "Algorithm" },
            { key: "stored", label: "Stored in E01", className: "break-all" },
            { key: "computed", label: "Computed now", className: "break-all" },
            { key: "match", label: "Match", render: (r) => (r.match == null ? "—" : r.match ? <span className="text-[#3ecf8e]">✓</span> : <span className="text-[#ff5a52]">✗</span>) },
          ]}
        />
      </Card>

      <div className="grid lg:grid-cols-2 gap-6">
        <Card title="Image">
          <dl className="grid grid-cols-[140px_1fr] gap-y-2 text-[13px]">
            {[
              ["Format", img.kind],
              ["Media size", fmtBytes(img.size)],
              ["Sector size", img.sector_size],
              ["Segments", img.segments.length],
              ["File", img.path],
            ].map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-white/40">{k}</dt>
                <dd className="break-all">{String(v)}</dd>
              </div>
            ))}
          </dl>
        </Card>
        <Card title="Acquisition metadata (E01 header)">
          <Table rows={Object.entries(img.headers || {}).map(([k, v]) => ({ k, v }))} empty="No acquisition header (raw image)." cols={[{ key: "k", label: "Field" }, { key: "v", label: "Value", className: "break-all" }]} />
        </Card>
      </div>

      <Card title="Partitions & file systems">
        <Table rows={img.partitions} empty="No partition table — the image is a single volume." cols={[{ key: "addr", label: "#" }, { key: "start_sector", label: "Start sector" }, { key: "sectors", label: "Sectors" }, { key: "description", label: "Description" }]} />
        <div className="flex flex-wrap gap-2 mt-4">
          {img.filesystems.map((f: Any) => (
            <span key={f.label} className="h-8 px-3 rounded-full bg-white/10 text-[12px] inline-flex items-center gap-2">
              <i className="bi bi-hdd-stack" /> {f.label} · {f.type} · offset {f.offset}
            </span>
          ))}
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ System */
export function SystemView({ c }: { c: Any }) {
  const a = c.artifacts;
  const os = a.software?.os || {};
  const F = c.findings;
  const hasWindows = !!(a.system?.computer_name || os.product || a.users?.length);
  return (
    <div className="flex flex-col gap-6">
      {!hasWindows && (
        <Card>
          <p className="text-white/60 text-[14px]">No Windows registry was found in this image, so system artifacts are empty. They fill in automatically for Windows system disks.</p>
        </Card>
      )}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Stat value={<span className="text-[clamp(20px,2.4vw,28px)]">{a.system?.computer_name || "—"}</span>} label="Computer name" />
        <Stat value={<span className="text-[clamp(16px,2vw,22px)]">{os.product || "—"}</span>} label={`Build ${os.build ?? "?"} · installed ${os.install_date?.slice(0, 10) ?? "?"}`} />
        <Stat value={<span className="text-[clamp(16px,2vw,22px)]">{a.system?.timezone || "—"}</span>} label="Time zone" />
      </div>
      {F.anti_forensics_programs.length > 0 && (
        <div className="rounded-2xl border border-[#ff5a52]/40 bg-[#ff5a52]/[0.07] p-5 text-[14px]">
          <i className="bi bi-exclamation-triangle text-[#ff5a52] mr-2" /> Anti-forensics / encryption software installed: <b>{F.anti_forensics_programs.join(", ")}</b>
        </div>
      )}
      <div className="grid lg:grid-cols-2 gap-6">
        <Card title="User accounts">
          <Table rows={a.users} cols={[{ key: "user", label: "User" }, { key: "created_or_changed", label: "Last changed" }]} />
        </Card>
        <Card title="USB storage history">
          <Table rows={a.system?.usb} empty="No USB storage devices recorded." cols={[{ key: "friendly_name", label: "Device" }, { key: "serial", label: "Serial", className: "break-all" }, { key: "last_seen", label: "Last seen" }]} />
        </Card>
        <Card title="Network interfaces">
          <Table rows={a.system?.network} cols={[{ key: "ip", label: "IP" }, { key: "dhcp_server", label: "DHCP" }, { key: "domain", label: "Domain" }]} />
        </Card>
        <Card title="Auto-start programs (persistence)">
          <Table rows={F.autoruns} cols={[{ key: "scope", label: "Scope" }, { key: "name", label: "Name" }, { key: "command", label: "Command", className: "break-all" }]} />
        </Card>
      </div>
      {a.user_activity?.map((u: Any) => (
        <Card key={u.user} title={`User activity · ${u.user}`}>
          <div className="grid lg:grid-cols-2 gap-6">
            <div>
              <p className="text-white/40 text-[12px] mb-2">Programs run (UserAssist)</p>
              <Table maxH="320px" rows={[...u.userassist].sort((x: Any, y: Any) => String(y.last_run).localeCompare(String(x.last_run)))} cols={[{ key: "program", label: "Program", className: "break-all" }, { key: "runs", label: "Runs" }, { key: "last_run", label: "Last run" }]} />
            </div>
            <div className="flex flex-col gap-4 text-[13px]">
              {[
                ["Recent documents", u.recent_docs],
                ["Run dialog commands", u.run_mru],
                ["Explorer searches", u.searches],
                ["Typed paths", u.typed_paths],
              ].map(([t, list]) => (
                <div key={t as string}>
                  <p className="text-white/40 text-[12px] mb-1.5">{t as string}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {(list as string[]).length ? (list as string[]).slice(0, 40).map((x, i) => <span key={i} dir="auto" className="ar px-2.5 py-1 rounded-lg bg-white/[0.06] text-white/75 text-[12px] break-all">{x}</span>) : <span className="text-white/25">—</span>}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      ))}
      <Card title={`Installed programs · ${a.software?.programs?.length ?? 0}`}>
        <Table rows={a.software?.programs} cols={[{ key: "name", label: "Name" }, { key: "version", label: "Version" }, { key: "publisher", label: "Publisher" }, { key: "install_date", label: "Installed" }]} />
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Browser */
export function BrowserView({ c }: { c: Any }) {
  const [q, setQ] = useState("");
  const visits = c.artifacts.visits as Any[];
  const shown = useMemo(() => (q ? visits.filter((v) => (v.url + " " + (v.title ?? "")).toLowerCase().includes(q.toLowerCase())) : visits), [q, visits]);
  return (
    <div className="flex flex-col gap-6">
      <div className="grid lg:grid-cols-[1fr_1.4fr] gap-6">
        <Card title="Most visited domains">
          {c.findings.top_domains.length ? <Bars data={c.findings.top_domains.map(([d, n]: [string, number]) => ({ label: d, value: n }))} /> : <p className="text-white/35 text-[13px]">No browser history found.</p>}
        </Card>
        <Card title="Downloads">
          <Table maxH="340px" rows={c.artifacts.downloads} empty="No downloads recorded." cols={[{ key: "time", label: "Time", className: "whitespace-nowrap" }, { key: "file", label: "Saved as", className: "break-all" }, { key: "url", label: "Source", className: "break-all" }]} />
        </Card>
      </div>
      <Card title={`History · ${visits.length.toLocaleString()} URLs`}>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter URLs…" className="w-full h-11 mb-4 rounded-xl bg-black border border-white/15 focus:border-white/50 outline-none px-4 text-[13px]" />
        <Table rows={shown.slice(0, 1000)} cols={[{ key: "time", label: "Last visit", className: "whitespace-nowrap" }, { key: "browser", label: "Browser" }, { key: "user", label: "User" }, { key: "url", label: "URL", className: "break-all" }, { key: "visits", label: "Visits" }]} />
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Images */
export function ImagesView({ c }: { c: Any }) {
  const [rows, setRows] = useState<FileRow[] | null>(null);
  const [onlyDel, setOnlyDel] = useState(false);
  const [sel, setSel] = useState<FileRow | null>(null);
  useEffect(() => {
    api.files(c.name, { images_only: true, sort: "size", limit: 300, ...(onlyDel ? { deleted: true } : {}) }).then((r) =>
      setRows(r.rows.filter((x) => !/\/Windows\/|\/Program Files|\/\$/.test(x.path))),
    );
  }, [c.name, onlyDel]);
  const gps = (c.artifacts.exif as Any[]).filter((e) => e.lat != null);
  return (
    <div className="flex flex-col gap-6">
      {gps.length > 0 && (
        <Card title="Photos with GPS location">
          <Table
            rows={gps}
            cols={[
              { key: "path", label: "Photo", className: "break-all" },
              { key: "model", label: "Camera", render: (r) => `${r.make ?? ""} ${r.model ?? ""}` },
              { key: "datetime", label: "Taken" },
              {
                key: "lat",
                label: "Location",
                render: (r) => (
                  <a className="underline decoration-white/30 hover:decoration-white" target="_blank" rel="noreferrer" href={`https://www.openstreetmap.org/?mlat=${r.lat}&mlon=${r.lon}#map=15/${r.lat}/${r.lon}`}>
                    {r.lat}, {r.lon} ↗
                  </a>
                ),
              },
            ]}
          />
        </Card>
      )}
      <Card
        title={`Pictures${rows ? ` · ${rows.length}` : ""}`}
        right={<Pill active={onlyDel} onClick={() => setOnlyDel((v) => !v)}><i className="bi bi-trash3 mr-1.5" />Deleted only</Pill>}
      >
        {!rows ? (
          <Spinner />
        ) : !rows.length ? (
          <p className="text-white/35 text-[13px]">No pictures found.</p>
        ) : (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 xl:grid-cols-6 gap-3">
            {rows.map((r, i) => (
              <motion.button
                key={`${r.partition}-${r.inode}`}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: Math.min(i, 30) * 0.02 }}
                onClick={() => setSel(r)}
                className="group relative aspect-square rounded-xl overflow-hidden border border-white/10 bg-white/5"
              >
                <img loading="lazy" src={api.fileUrl(c.name, r.partition, r.inode!)} alt={r.name} className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" />
                <span className="absolute inset-x-0 bottom-0 p-2 text-[11px] text-left bg-gradient-to-t from-black/90 to-transparent truncate">
                  {r.deleted && <i className="bi bi-trash3 text-[#ff7b74] mr-1" />}
                  {r.name}
                </span>
              </motion.button>
            ))}
          </div>
        )}
      </Card>
      <FileDrawer caseName={c.name} file={sel} onClose={() => setSel(null)} />
    </div>
  );
}

/* ------------------------------------------------------------------ Timeline */
export function TimelineView({ c }: { c: Any }) {
  const [src, setSrc] = useState("");
  const [d, setD] = useState<Any>(null);
  useEffect(() => {
    setD(null);
    api.timeline(c.name, src).then(setD);
  }, [c.name, src]);
  const days = useMemo(() => {
    if (!d) return [];
    const m = new Map<string, number>();
    for (const h of d.histogram) m.set(h.day, (m.get(h.day) ?? 0) + h.n);
    return [...m.entries()].sort();
  }, [d]);
  const max = Math.max(1, ...days.map(([, n]) => n));
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap gap-2">
        <Pill active={!src} onClick={() => setSrc("")}>All sources</Pill>
        {d?.sources?.map((s: string) => (
          <Pill key={s} active={src === s} onClick={() => setSrc(s)}>
            <span className="ar">{s}</span>
          </Pill>
        ))}
      </div>
      {!d ? (
        <Spinner />
      ) : (
        <>
          <Card title={`Activity over time · ${days.length} days`}>
            <div className="flex items-end gap-[2px] h-40 overflow-x-auto thin-scroll" data-lenis-prevent>
              {days.map(([day, n], i) => (
                <motion.div
                  key={day}
                  title={`${day}: ${n} events`}
                  initial={{ height: 0 }}
                  animate={{ height: `${Math.max(3, (n / max) * 100)}%` }}
                  transition={{ duration: 0.6, delay: Math.min(i, 60) * 0.01 }}
                  className="flex-1 min-w-[4px] bg-white/70 hover:bg-white rounded-t-sm"
                />
              ))}
            </div>
            {days.length > 0 && (
              <div className="flex justify-between text-white/30 text-[11px] mt-2">
                <span>{days[0][0]}</span>
                <span>{days[days.length - 1][0]}</span>
              </div>
            )}
          </Card>
          <Card title={`Key events · ${d.events.length}`}>
            <div className="flex flex-col max-h-[60vh] overflow-auto thin-scroll pr-2" data-lenis-prevent>
              {d.events.map((e: Any, i: number) => (
                <div key={i} className="grid grid-cols-[150px_1fr] sm:grid-cols-[170px_160px_1fr] gap-x-4 gap-y-1 py-3 border-b border-white/[0.06] text-[12.5px]">
                  <span className="text-white/40 tabular-nums">{e.time}</span>
                  <span className="ar text-white/80 flex items-center gap-2">
                    <span className={`w-1.5 h-1.5 rounded-full ${e.risk >= 40 ? "bg-[#ff5a52]" : e.risk > 0 ? "bg-[#f5b14c]" : "bg-white/40"}`} />
                    {e.event}
                  </span>
                  <span dir="auto" className="ar text-white/55 break-all col-span-2 sm:col-span-1">{e.detail}</span>
                </div>
              ))}
            </div>
          </Card>
        </>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ Assistant */
const SUGGESTIONS = [
  "اكتب ملخص تحقيق احترافي: ماذا حدث على هذا الجهاز؟ وما أخطر الأدلة؟",
  "هل يوجد دليل على محاولة إخفاء أو حذف ملفات؟",
  "هل يوجد دليل على تسريب بيانات عبر USB؟",
  "ما الخطوات التالية التي تقترحها على المحقق؟",
];

export function Assistant({ c }: { c: Any }) {
  const [models, setModels] = useState<string[] | null>(null);
  const [model, setModel] = useState("");
  const [msgs, setMsgs] = useState<{ role: string; content: string }[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.models().then((m) => {
      setModels(m);
      setModel(m.find((x) => x.startsWith("qwen3")) ?? m.find((x) => x.includes("qwen2.5:7b")) ?? m[0] ?? "");
    });
  }, []);
  useEffect(() => end.current?.scrollIntoView({ behavior: "smooth", block: "end" }), [msgs.length, busy]);

  const send = async (text: string) => {
    if (!text.trim() || busy) return;
    const next = [...msgs, { role: "user", content: text.trim() }];
    setMsgs(next);
    setInput("");
    setBusy(true);
    try {
      const r = await api.chat(c.name, model, next);
      setMsgs([...next, { role: "assistant", content: r.answer }]);
    } catch (e) {
      setMsgs([...next, { role: "assistant", content: `⚠️ ${(e as Error).message}` }]);
    } finally {
      setBusy(false);
    }
  };

  if (models === null) return <Spinner />;
  if (!models.length)
    return (
      <Card title="Local investigator">
        <p className="text-white/60 text-[14px] leading-relaxed">Ollama is not running. Start Ollama (ollama.com) and reload — the assistant runs entirely on this computer.</p>
      </Card>
    );

  return (
    <div className="flex flex-col gap-4 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-white/40 text-[12px]">
          <i className="bi bi-cpu mr-2" />
          Runs locally · evidence never leaves this computer
        </p>
        <select value={model} onChange={(e) => setModel(e.target.value)} className="h-9 rounded-[11px] bg-white/[0.06] border border-white/10 px-3 text-[13px] outline-none">
          {models.map((m) => (
            <option key={m} value={m} className="bg-black">{m}</option>
          ))}
        </select>
      </div>

      <div className="flex flex-col gap-4 min-h-[300px]">
        {!msgs.length && (
          <div className="grid sm:grid-cols-2 gap-3">
            {SUGGESTIONS.map((s) => (
              <button key={s} onClick={() => send(s)} className="ar text-right rounded-xl border border-white/10 hover:border-white/30 bg-white/[0.03] p-4 text-[14px] text-white/75 leading-7" dir="rtl">
                {s}
              </button>
            ))}
          </div>
        )}
        {msgs.map((m, i) => (
          <motion.div
            key={i}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className={`rounded-2xl p-4 sm:p-5 max-w-[92%] ${m.role === "user" ? "self-end bg-white text-black" : "self-start border border-white/10 bg-white/[0.03]"}`}
          >
            <div dir="auto" className="ar whitespace-pre-wrap text-[14.5px] leading-8">{m.content}</div>
          </motion.div>
        ))}
        {busy && <Spinner label="Analyzing the evidence…" />}
        <div ref={end} />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          send(input);
        }}
        className="sticky bottom-4 flex gap-2 bg-black/80 backdrop-blur-md p-2 rounded-2xl border border-white/10"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          dir="auto"
          placeholder="اسأل عن الأدلة… / Ask about the evidence…"
          className="ar flex-1 h-11 bg-transparent outline-none px-3 text-[14px]"
        />
        <button disabled={busy || !input.trim()} className="h-11 px-5 rounded-xl bg-white text-black font-bold text-[13px] disabled:opacity-30">
          <i className="bi bi-arrow-up" />
        </button>
      </form>
    </div>
  );
}

/* ------------------------------------------------------------------ Report */
export function ReportView({ c }: { c: Any }) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-3">
        <a href={api.reportUrl(c.name, true)} className="h-11 px-6 rounded-full bg-white text-black font-bold text-[13px] inline-flex items-center gap-2 hover:bg-[#e2e2e6]">
          <i className="bi bi-download" /> Download report
        </a>
        <a href={api.reportUrl(c.name)} target="_blank" rel="noreferrer" className="h-11 px-6 rounded-full bg-white/10 hover:bg-white/20 text-[13px] inline-flex items-center gap-2">
          <i className="bi bi-printer" /> Open & print to PDF
        </a>
      </div>
      <iframe title="report" src={api.reportUrl(c.name)} className="w-full h-[75vh] rounded-2xl border border-white/10 bg-white" />
    </div>
  );
}

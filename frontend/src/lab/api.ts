export type Counts = {
  files: number; dirs: number; deleted: number; deleted_recoverable: number; suspicious: number;
  high_risk: number; disguised_exec: number; encrypted_like: number; exif_gps: number;
};
export type CaseSummary = { name: string; image: string; analyzed_at: string; counts: Counts };
export type FileRow = {
  partition: string; inode: number | null; path: string; name: string; size: number; deleted: boolean;
  recoverable: boolean | null; signature: string | null; entropy: number | null; ext_mismatch: boolean | null;
  md5: string | null; mtime: number | null; atime: number | null; crtime: number | null; risk: number;
  anomaly: number; reasons: string;
};
export type Job = { id: string; state: "running" | "done" | "error"; stage: string; progress: number; logs: { t: number; msg: string }[]; case: string | null; error: string | null };
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Any = any;

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, init);
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).detail ?? msg; } catch { /* not json */ }
    throw new Error(String(msg));
  }
  return r.json();
}

export const api = {
  images: () => req<{ path: string; name: string; size: number }[]>("/api/images"),
  cases: () => req<CaseSummary[]>("/api/cases"),
  case: (n: string) => req<Any>(`/api/cases/${n}`),
  analyze: (path: string, verify_hash: boolean) =>
    req<Job>("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path, verify_hash }) }),
  job: (id: string) => req<Job>(`/api/jobs/${id}`),
  files: (n: string, p: Record<string, string | number | boolean>) =>
    req<{ total: number; rows: FileRow[] }>(`/api/cases/${n}/files?` + new URLSearchParams(Object.entries(p).map(([k, v]) => [k, String(v)]))),
  preview: (n: string, part: string, inode: number) => req<{ kind: string; text?: string }>(`/api/cases/${n}/preview/${part}/${inode}`),
  fileUrl: (n: string, part: string, inode: number, download = false) => `/api/cases/${n}/file/${part}/${inode}${download ? "?download=true" : ""}`,
  timeline: (n: string, source = "") => req<Any>(`/api/cases/${n}/timeline?source=${encodeURIComponent(source)}`),
  models: () => req<string[]>("/api/llm/models"),
  chat: (n: string, model: string, messages: { role: string; content: string }[]) =>
    req<{ answer: string }>(`/api/cases/${n}/chat`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ model, messages }) }),
  reportUrl: (n: string, download = false) => `/api/cases/${n}/report${download ? "?download=true" : ""}`,
};

export const fmtBytes = (b: number) => {
  if (!b) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
  return `${(b / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
};
export const fmtTime = (s: number | null | undefined) =>
  s ? new Date(s * 1000).toISOString().replace("T", " ").slice(0, 19) : "—";

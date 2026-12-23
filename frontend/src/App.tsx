import { useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, ArrowDownToLine, CheckCircle2, ChevronRight, CircleDot, Clock3, FileCode2, FolderSearch, RefreshCw, Shield, ShieldAlert, SlidersHorizontal, Terminal, X } from "lucide-react";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

type Finding = {
  rule_id: string; severity: "high" | "medium" | "low"; confidence: string;
  path: string; line: number; message: string; recommendation: string; policy_action: string;
};
type Scan = {
  id: string; target: string; created_at: string;
  summary: { total: number; high: number; medium: number; low: number };
  findings: Finding[];
};
type HistoryItem = {
  id: string; target: string; created_at: string;
  finding_count: number; high_count: number; medium_count: number; low_count: number;
};

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(API + path, {
    ...init, headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}

function timeLabel(value: string) {
  return new Date(value).toLocaleString();
}

export default function App() {
  const [health, setHealth] = useState<{status:string;engine_available:boolean;engine_version:string} | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [active, setActive] = useState<Scan | null>(null);
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [policy, setPolicy] = useState("rules: {}\n");
  const [policyOpen, setPolicyOpen] = useState(false);
  const [toast, setToast] = useState("");

  async function refresh() {
    try {
      const [h, rows, p] = await Promise.all([
        api<typeof health>("/api/health"), api<HistoryItem[]>("/api/scans"),
        api<{content:string}>("/api/policy"),
      ]);
      setHealth(h); setHistory(rows); setPolicy(p.content);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not connect to the API.");
    }
  }
  useEffect(() => { void refresh(); }, []);

  async function runScan(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setError(""); setActive(null);
    try {
      const result = await api<Scan>("/api/scans", { method: "POST", body: JSON.stringify({path: target}) });
      setActive(result); await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : "Scan failed."); }
    finally { setBusy(false); }
  }

  async function openScan(id: string) {
    setError("");
    try { setActive(await api<Scan>(`/api/scans/${id}`)); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not load scan."); }
  }

  async function savePolicy() {
    setError("");
    try {
      await api("/api/policy", {method:"PUT", body:JSON.stringify({content:policy})});
      setToast("Policy saved"); setPolicyOpen(false); window.setTimeout(()=>setToast(""), 2500);
    } catch(e) { setError(e instanceof Error ? e.message : "Policy could not be saved."); }
  }

  function downloadReport(format: "json" | "sarif") {
    if (!active) return;
    const link = document.createElement("a");
    link.href = `${API}/api/scans/${active.id}/report?format=${format}`;
    link.download = `aisg-${active.id}.${format === "sarif" ? "sarif" : "json"}`;
    document.body.appendChild(link); link.click(); link.remove();
  }

  const findings = useMemo(() => (active?.findings || []).filter(f =>
    (severity === "all" || f.severity === severity) &&
    `${f.rule_id} ${f.path} ${f.message}`.toLowerCase().includes(query.toLowerCase())
  ), [active, severity, query]);

  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><b>AISG</b><small>SECURITY GATE</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <div className="nav-item selected"><Activity size={17}/> Overview</div>
      <button className="nav-item" onClick={()=>setPolicyOpen(true)}><SlidersHorizontal size={17}/> Policy configuration</button>
      <div className="side-bottom">
        <div className="engine-card"><span className="pulse"/><div><b>Scanner engine</b><small>{health?.engine_available ? `AISG v${health.engine_version}` : "Not connected"}</small></div></div>
        <div className="side-foot">LOCAL-FIRST · PRIVATE BY DESIGN</div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar"><div><span className="crumb">Workspace</span><ChevronRight size={14}/><b>Overview</b></div><div className="top-actions"><span className={health?.engine_available ? "status online" : "status offline"}><i/> {health?.engine_available ? "Engine online" : "Engine unavailable"}</span><button className="icon-btn" onClick={()=>void refresh()} title="Refresh"><RefreshCw size={16}/></button></div></header>
      <section className="content">
        <div className="page-heading"><div><div className="eyebrow">SECURITY POSTURE</div><h1>Security overview</h1><p>Scan AI agent repositories and review security findings.</p></div><div className="heading-icon"><ShieldAlert size={25}/></div></div>

        <form className="scan-box" onSubmit={runScan}>
          <div className="scan-icon"><Terminal size={19}/></div><div className="scan-input"><label htmlFor="scan-path">SCAN TARGET PATH</label><input id="scan-path" value={target} onChange={e=>setTarget(e.target.value)} placeholder="/absolute/path/to/your/agent-project" required/><small>Path must exist on the machine running the AISG API.</small></div>
          <button className="primary" disabled={busy || !health?.engine_available}>{busy ? <><RefreshCw className="spin" size={16}/> Scanning…</> : <><FolderSearch size={16}/> Run scan</>}</button>
        </form>

        {error && <div className="error-banner"><AlertTriangle size={16}/>{error}<button onClick={()=>setError("")}><X size={15}/></button></div>}
        {!health?.engine_available && <div className="notice"><AlertTriangle size={17}/><span><b>Scanner engine not ready.</b> Start the backend and install its requirements to enable scanning.</span></div>}

        <div className="section-head"><div><h2>{active ? "Latest scan" : "Workspace snapshot"}</h2><p>{active ? active.target : "Select a previous scan or run a new one."}</p></div>{active && <div className="export-actions"><button className="secondary" onClick={()=>downloadReport("json")}><ArrowDownToLine size={15}/> JSON</button><button className="secondary" onClick={()=>downloadReport("sarif")}><ArrowDownToLine size={15}/> SARIF</button></div>}</div>

        <div className="stats-grid">
          <Stat label="Total findings" value={active?.summary.total ?? history[0]?.finding_count ?? 0} icon={<ShieldAlert/>} tone="purple"/>
          <Stat label="High severity" value={active?.summary.high ?? history[0]?.high_count ?? 0} icon={<AlertTriangle/>} tone="red"/>
          <Stat label="Medium severity" value={active?.summary.medium ?? history[0]?.medium_count ?? 0} icon={<CircleDot/>} tone="amber"/>
          <Stat label="Low severity" value={active?.summary.low ?? history[0]?.low_count ?? 0} icon={<CheckCircle2/>} tone="green"/>
        </div>

        <div className="panel findings-panel">
          <div className="panel-head"><div><h2>Findings</h2><p>{findings.length} results {active ? "in selected scan" : "in latest scan"}</p></div><div className="filters"><input aria-label="Search findings" placeholder="Search rules or files…" value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Filter severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="all">All severity</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div></div>
          {!active && history.length === 0 ? <Empty title="No scans yet" body="Enter a local repository path above to run your first security scan."/> :
          findings.length === 0 ? <Empty title="No findings to display" body="Run a scan or adjust the active filters."/> :
          <div className="finding-list">{findings.map((f,i)=><div className="finding" key={`${f.rule_id}-${f.path}-${f.line}-${i}`}><div className={`severity ${f.severity}`}>{f.severity}</div><div className="finding-main"><div className="finding-title">{f.rule_id}</div><div className="finding-message">{f.message}</div><div className="finding-meta"><span><FileCode2 size={13}/>{f.path}:{f.line}</span><span>Confidence: {f.confidence}</span><span>Policy: {f.policy_action}</span></div><div className="recommendation"><b>Recommendation</b>{f.recommendation}</div></div></div>)}</div>}
        </div>

        <div className="panel history-panel"><div className="panel-head"><div><h2>Recent scan history</h2><p>Stored locally on the backend host</p></div><Clock3 size={18}/></div>
          {history.length === 0 ? <Empty title="History is empty" body="Completed scans will appear here."/> : <div className="history-list">{history.map(row=><button className={`history-row ${active?.id===row.id ? "active" : ""}`} key={row.id} onClick={()=>void openScan(row.id)}><span className="history-symbol"><FileCode2 size={17}/></span><span className="history-target"><b>{row.target.split("/").filter(Boolean).slice(-1)[0] || row.target}</b><small>{row.target}</small></span><span className="history-count">{row.finding_count} findings</span><span className="history-date">{timeLabel(row.created_at)}</span><ChevronRight size={16}/></button>)}</div>}
        </div>
        <footer>AI SECURITY GATE <span>·</span> STATIC ANALYSIS FOR AI SYSTEMS <span>·</span> LOCAL-FIRST</footer>
      </section>
    </main>

    {policyOpen && <div className="modal-backdrop" onClick={()=>setPolicyOpen(false)}><div className="modal" onClick={e=>e.stopPropagation()}><div className="modal-head"><div><h2>Policy configuration</h2><p>Edit the YAML policy used by the AISG engine.</p></div><button className="icon-btn" onClick={()=>setPolicyOpen(false)}><X size={18}/></button></div><textarea className="policy-editor" spellCheck={false} value={policy} onChange={e=>setPolicy(e.target.value)}/><div className="modal-foot"><span>Saved locally on the backend host</span><button className="primary" onClick={()=>void savePolicy()}>Validate & save policy</button></div></div></div>}
    {toast && <div className="toast"><CheckCircle2 size={16}/>{toast}</div>}
  </div>;
}

function Stat({label,value,icon,tone}:{label:string;value:number;icon:React.ReactNode;tone:string}) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><small>{label}</small><strong>{value}</strong></div><span className="stat-accent"/></div>;
}
function Empty({title,body}:{title:string;body:string}) {
  return <div className="empty"><div className="empty-icon"><Shield size={20}/></div><b>{title}</b><p>{body}</p></div>;
}

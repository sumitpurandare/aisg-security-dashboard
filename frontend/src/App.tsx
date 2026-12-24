import { useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, ArrowDownToLine, CheckCircle2, ChevronRight, CircleDot, Clock3, FileCode2, FolderSearch, RefreshCw, Shield, ShieldAlert, SlidersHorizontal, Terminal, X } from "lucide-react";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

type Finding = {
  rule_id: string; severity: "critical" | "high" | "medium" | "low"; confidence: string;
  path: string; line: number; message: string; recommendation: string; policy_action: string;
};
type Scan = {
  id: string; target: string; created_at: string;
  summary: { total: number; critical: number; high: number; medium: number; low: number };
  findings: Finding[];
};
type HistoryItem = {
  id: string; target: string; created_at: string;
  finding_count: number; critical_count: number; high_count: number; medium_count: number; low_count: number;
};

const RAG_RULES = [
  { id: "AISG-RAG-UNSAFE-DESERIALIZATION", label: "Unsafe deserialization" },
  { id: "AISG-RAG-UNSCOPED-RETRIEVAL", label: "Unscoped retrieval" },
  { id: "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT", label: "Untrusted system context" },
  { id: "AISG-RAG-REMOTE-CODE-EXECUTION", label: "Remote code execution" },
] as const;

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


  function downloadCsv() {
    if (!active) return;
    const columns = ["rule_id","severity","confidence","path","line","message","recommendation","policy_action"] as const;
    const quote = (value: unknown) => '"' + String(value ?? "").replace(/"/g, '""') + '"';
    const csv = [columns.join(","), ...active.findings.map(f => columns.map(key => quote(f[key])).join(","))].join("\\r\\n");
    const blob = new Blob(["\\uFEFF" + csv], {type:"text/csv;charset=utf-8;"});
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url; link.download = `aisg-${active.id}.csv`;
    document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  }

  const findings = useMemo(() => (active?.findings || []).filter(f =>
    (severity === "all" || f.severity === severity) &&
    `${f.rule_id} ${f.path} ${f.message}`.toLowerCase().includes(query.toLowerCase())
  ), [active, severity, query]);

  const ragRuleCounts = useMemo(() => RAG_RULES.map(rule => ({
    ...rule,
    count: (active?.findings || []).filter(f => f.rule_id === rule.id).length,
  })), [active]);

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

        <div className="section-head"><div><h2>{active ? "Latest scan" : "Workspace snapshot"}</h2><p>{active ? active.target : "Select a previous scan or run a new one."}</p></div>{active && <div className="export-actions"><button className="secondary csv-button" onClick={downloadCsv}><ArrowDownToLine size={15}/> CSV</button><button className="secondary" onClick={()=>downloadReport("json")}><ArrowDownToLine size={15}/> JSON</button><button className="secondary" onClick={()=>downloadReport("sarif")}><ArrowDownToLine size={15}/> SARIF</button></div>}</div>

        <div className="stats-grid">
          <Stat label="Total findings" value={active?.summary.total ?? history[0]?.finding_count ?? 0} icon={<ShieldAlert/>} tone="purple"/>
          <Stat label="Critical severity" value={active?.summary.critical ?? history[0]?.critical_count ?? 0} icon={<ShieldAlert/>} tone="red"/>\n          <Stat label="High severity" value={active?.summary.high ?? history[0]?.high_count ?? 0} icon={<AlertTriangle/>} tone="red"/>
          <Stat label="Medium severity" value={active?.summary.medium ?? history[0]?.medium_count ?? 0} icon={<CircleDot/>} tone="amber"/>
          <Stat label="Low severity" value={active?.summary.low ?? history[0]?.low_count ?? 0} icon={<CheckCircle2/>} tone="green"/>
        </div>


        <div className="analytics-grid">
          <div className="panel chart-panel"><div className="panel-head"><div><h2>Findings by severity</h2><p>Distribution for the selected scan</p></div></div>{active ? <SeverityChart summary={active.summary}/> : <Empty title="Select a scan" body="Open a scan from history to see its severity distribution."/>}</div>
          <div className="panel chart-panel"><div className="panel-head"><div><h2>Findings by rule</h2><p>Most frequent detection rules</p></div></div>{active ? <RuleChart findings={active.findings}/> : <Empty title="No scan selected" body="Rule breakdown appears when a scan is selected."/>}</div>
          <div className="panel chart-panel trend-panel"><div className="panel-head"><div><h2>Scan trend</h2><p>Findings across recent scans</p></div></div>{history.length ? <TrendChart history={history.slice(0,7).reverse()}/> : <Empty title="No scan history" body="Run scans to build a trend over time."/>}</div>
        </div>
\n        <div className="panel rag-panel">
          <div className="panel-head">
            <div><h2>RAG security coverage</h2><p>Results for the four integrated RAG detection rules</p></div>
            {active && <span className="rag-total">{ragRuleCounts.reduce((sum, rule) => sum + rule.count, 0)} matches</span>}
          </div>
          {active ? <div className="rag-rule-grid">{ragRuleCounts.map(rule => (
            <div className="rag-rule" key={rule.id}>
              <span className={rule.count > 0 ? "rag-indicator detected" : "rag-indicator"} />
              <div><b>{rule.label}</b><small>{rule.id}</small></div>
              <strong>{rule.count}</strong>
            </div>
          ))}</div> : <Empty title="Select a scan" body="Run or open a scan to see which RAG security rules matched."/>}
        </div>

        <div className="panel findings-panel">
          <div className="panel-head"><div><h2>Findings</h2><p>{findings.length} results {active ? "in selected scan" : "in latest scan"}</p></div><div className="filters"><input aria-label="Search findings" placeholder="Search rules or files…" value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Filter severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="all">All severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div></div>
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


function SeverityChart({summary}:{summary:Scan["summary"]}) {
  const total=summary.total||0, values=[{label:"Critical",value:summary.critical,color:"#d75cff"},{label:"High",value:summary.high,color:"#ff647c"},{label:"Medium",value:summary.medium,color:"#f4b84f"},{label:"Low",value:summary.low,color:"#42d6a0"}];
  let offset=0; const circumference=2*Math.PI*48;
  return <div className="severity-chart"><svg viewBox="0 0 130 130" role="img" aria-label={`${total} total findings by severity`}><circle cx="65" cy="65" r="48" fill="none" stroke="#26334b" strokeWidth="13"/>{values.map(v=>{const length=total?v.value/total*circumference:0;const circle=<circle key={v.label} cx="65" cy="65" r="48" fill="none" stroke={v.color} strokeWidth="13" strokeDasharray={`${length} ${circumference-length}`} strokeDashoffset={-offset} transform="rotate(-90 65 65)"/>;offset+=length;return circle;})}<text x="65" y="62" textAnchor="middle" className="donut-total">{total}</text><text x="65" y="78" textAnchor="middle" className="donut-label">Findings</text></svg><div className="chart-legend">{values.map(v=><div key={v.label}><i style={{background:v.color}}/><span>{v.label}</span><b>{v.value} <small>({total?Math.round(v.value/total*100):0}%)</small></b></div>)}</div></div>;
}
function RuleChart({findings}:{findings:Finding[]}) {
 const counts=Object.entries(findings.reduce<Record<string,number>>((a,f)=>{const k=f.rule_id.replace(/^AISG-/,"").slice(0,23);a[k]=(a[k]||0)+1;return a;},{})).sort((a,b)=>b[1]-a[1]).slice(0,5);const max=Math.max(1,...counts.map(x=>x[1]));
 return counts.length?<div className="rule-chart">{counts.map(([label,value])=><div className="rule-bar-row" key={label}><span title={label}>{label}</span><div><i style={{width:`${value/max*100}%`}}/></div><b>{value}</b></div>)}</div>:<Empty title="No findings" body="No rule categories to chart for this scan."/>;
}
function TrendChart({history}:{history:HistoryItem[]}) {
 const max=Math.max(1,...history.map(x=>x.finding_count)),width=Math.max(300,history.length*72);
 const points=history.map((x,i)=>({x:30+i*(width-60)/Math.max(1,history.length-1),y:112-x.finding_count/max*88,...x}));
 return <div className="trend-chart"><svg viewBox={`0 0 ${width} 145`} preserveAspectRatio="none" role="img" aria-label="Findings across recent scans"><line x1="20" y1="112" x2={width-15} y2="112" stroke="#293650"/><polyline points={points.map(p=>`${p.x},${p.y}`).join(" ")} fill="none" stroke="#42d68d" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>{points.map(p=><g key={p.id}><circle cx={p.x} cy={p.y} r="4" fill="#42d68d"/><text x={p.x} y={p.y-10} textAnchor="middle" className="trend-value">{p.finding_count}</text><text x={p.x} y="132" textAnchor="middle" className="trend-label">{new Date(p.created_at).toLocaleDateString(undefined,{month:"short",day:"numeric"})}</text></g>)}</svg></div>;
}

function Stat({label,value,icon,tone}:{label:string;value:number;icon:React.ReactNode;tone:string}) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><small>{label}</small><strong>{value}</strong></div><span className="stat-accent"/></div>;
}
function Empty({title,body}:{title:string;body:string}) {
  return <div className="empty"><div className="empty-icon"><Shield size={20}/></div><b>{title}</b><p>{body}</p></div>;
}

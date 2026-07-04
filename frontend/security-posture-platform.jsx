import React, { useState, useEffect, useRef, useMemo } from "react";
import {
  Shield, ShieldCheck, Activity, LayoutDashboard, ListChecks, AlertTriangle,
  Building2, Users, Plug, Globe, RefreshCw, CheckCircle2, XCircle, Clock,
  ChevronRight, Search, Radio, Lock, FileText, Eye, ArrowLeft, Zap,
  Server, GitBranch, Cloud, KeyRound, Database, Laptop, Plus, Download
} from "lucide-react";

/* ---------------------------------------------------------------------------
   AEGISGRID — Continuous Security Posture & Compliance Automation
   Admin console + public Trust Center (customer-facing live posture)
--------------------------------------------------------------------------- */

const T = {
  ink: "#131A22",
  paper: "#F5F7F4",
  panel: "#FFFFFF",
  line: "#E3E7E0",
  brand: "#0F5E59",
  brandSoft: "#E3F0EE",
  pass: "#17845F",
  passSoft: "#E6F3ED",
  warn: "#B26A00",
  warnSoft: "#FBF0DC",
  fail: "#B3261E",
  failSoft: "#FBE7E5",
  muted: "#66716B",
  mono: "'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
  display: "'Space Grotesk', 'Segoe UI', system-ui, sans-serif",
  body: "'Inter', 'Segoe UI', system-ui, sans-serif",
};

const FRAMEWORKS = [
  { id: "soc2", name: "SOC 2 Type II", short: "SOC 2", desc: "Trust Services Criteria — Security, Availability, Confidentiality", color: "#0F5E59" },
  { id: "iso", name: "ISO/IEC 27001:2022", short: "ISO 27001", desc: "Information Security Management System (ISMS)", color: "#1D4E89" },
  { id: "gdpr", name: "GDPR", short: "GDPR", desc: "EU General Data Protection Regulation", color: "#6B3FA0" },
  { id: "hipaa", name: "HIPAA", short: "HIPAA", desc: "US Health Insurance Portability & Accountability Act", color: "#8A4B2D" },
];

const CATEGORIES = [
  "Access Control", "Infrastructure", "Data Protection", "Endpoint Security",
  "Change Management", "Vendor Risk", "HR Security", "Incident Response",
];

const seedControls = [
  { id: "AC-01", name: "MFA enforced for all identity provider accounts", cat: "Access Control", fw: ["soc2", "iso", "hipaa"], src: "Okta", owner: "R. Mehta", status: "pass" },
  { id: "AC-02", name: "SSO required for production admin consoles", cat: "Access Control", fw: ["soc2", "iso"], src: "Okta", owner: "R. Mehta", status: "pass" },
  { id: "AC-03", name: "Quarterly user access reviews completed", cat: "Access Control", fw: ["soc2", "iso", "gdpr"], src: "Manual", owner: "S. Iyer", status: "warn" },
  { id: "AC-04", name: "Offboarded employees deprovisioned within 24h", cat: "Access Control", fw: ["soc2", "iso", "hipaa"], src: "Okta + HRIS", owner: "S. Iyer", status: "pass" },
  { id: "IN-01", name: "Production databases encrypted at rest (AES-256)", cat: "Infrastructure", fw: ["soc2", "iso", "hipaa", "gdpr"], src: "AWS", owner: "A. Shah", status: "pass" },
  { id: "IN-02", name: "No security groups open to 0.0.0.0/0 on port 22", cat: "Infrastructure", fw: ["soc2", "iso"], src: "AWS", owner: "A. Shah", status: "fail" },
  { id: "IN-03", name: "Daily automated backups with 35-day retention", cat: "Infrastructure", fw: ["soc2", "iso", "hipaa"], src: "AWS", owner: "A. Shah", status: "pass" },
  { id: "IN-04", name: "CloudTrail / audit logging enabled in all regions", cat: "Infrastructure", fw: ["soc2", "iso"], src: "AWS", owner: "A. Shah", status: "pass" },
  { id: "IN-05", name: "TLS 1.2+ enforced on all public endpoints", cat: "Infrastructure", fw: ["soc2", "iso", "gdpr"], src: "AWS", owner: "A. Shah", status: "pass" },
  { id: "DP-01", name: "Customer data classified and inventoried", cat: "Data Protection", fw: ["gdpr", "iso", "hipaa"], src: "Manual", owner: "P. Nair", status: "pass" },
  { id: "DP-02", name: "Data processing agreements signed with subprocessors", cat: "Data Protection", fw: ["gdpr"], src: "Manual", owner: "P. Nair", status: "pass" },
  { id: "DP-03", name: "Data retention & deletion policy enforced", cat: "Data Protection", fw: ["gdpr", "iso"], src: "Manual", owner: "P. Nair", status: "warn" },
  { id: "EP-01", name: "Disk encryption enabled on all employee laptops", cat: "Endpoint Security", fw: ["soc2", "iso", "hipaa"], src: "MDM (Kandji)", owner: "IT Ops", status: "pass" },
  { id: "EP-02", name: "Screen lock ≤ 5 min on all managed devices", cat: "Endpoint Security", fw: ["soc2", "iso"], src: "MDM (Kandji)", owner: "IT Ops", status: "pass" },
  { id: "EP-03", name: "Anti-malware active and up to date on endpoints", cat: "Endpoint Security", fw: ["soc2", "hipaa"], src: "MDM (Kandji)", owner: "IT Ops", status: "warn" },
  { id: "CM-01", name: "Branch protection & mandatory code review on main", cat: "Change Management", fw: ["soc2", "iso"], src: "GitHub", owner: "Eng Leads", status: "pass" },
  { id: "CM-02", name: "CI security scanning (SAST) on every pull request", cat: "Change Management", fw: ["soc2", "iso"], src: "GitHub", owner: "Eng Leads", status: "pass" },
  { id: "CM-03", name: "No secrets committed to source repositories", cat: "Change Management", fw: ["soc2", "iso"], src: "GitHub", owner: "Eng Leads", status: "pass" },
  { id: "VR-01", name: "Critical vendors reviewed annually", cat: "Vendor Risk", fw: ["soc2", "iso", "gdpr"], src: "Manual", owner: "P. Nair", status: "pass" },
  { id: "HR-01", name: "Background checks completed for all new hires", cat: "HR Security", fw: ["soc2", "iso", "hipaa"], src: "HRIS", owner: "HR", status: "pass" },
  { id: "HR-02", name: "Annual security awareness training ≥ 95% complete", cat: "HR Security", fw: ["soc2", "iso", "hipaa", "gdpr"], src: "LMS", owner: "HR", status: "warn" },
  { id: "IR-01", name: "Incident response plan tested in last 12 months", cat: "Incident Response", fw: ["soc2", "iso", "hipaa"], src: "Manual", owner: "CISO", status: "pass" },
  { id: "IR-02", name: "On-call rotation & alerting configured", cat: "Incident Response", fw: ["soc2"], src: "PagerDuty", owner: "SRE", status: "pass" },
  { id: "IR-03", name: "Vulnerability scans run weekly, criticals fixed < 15d", cat: "Incident Response", fw: ["soc2", "iso"], src: "Scanner", owner: "SecEng", status: "fail" },
].map((c, i) => ({ ...c, lastChecked: Date.now() - (i * 47 + 60) * 1000 }));

const seedRisks = [
  { id: 1, title: "Single region deployment — availability risk", likelihood: 2, impact: 4, owner: "A. Shah", status: "Mitigating", treatment: "Multi-AZ failover planned Q3" },
  { id: 2, title: "Legacy service without SSO integration", likelihood: 3, impact: 3, owner: "R. Mehta", status: "Open", treatment: "Migration to Okta OIDC in progress" },
  { id: 3, title: "Vendor concentration risk (single cloud provider)", likelihood: 2, impact: 3, owner: "CISO", status: "Accepted", treatment: "Accepted with exec sign-off, review annually" },
  { id: 4, title: "Phishing susceptibility above industry baseline", likelihood: 4, impact: 3, owner: "HR / SecEng", status: "Mitigating", treatment: "Monthly simulated phishing + targeted training" },
  { id: 5, title: "Unpatched critical CVEs on 2 internal hosts", likelihood: 3, impact: 4, owner: "SecEng", status: "Open", treatment: "Patch window scheduled this week" },
];

const seedVendors = [
  { id: 1, name: "Amazon Web Services", type: "Cloud infrastructure", tier: "Critical", dpa: true, soc2: true, review: "Mar 2026", status: "Approved" },
  { id: 2, name: "Okta", type: "Identity provider", tier: "Critical", dpa: true, soc2: true, review: "Jan 2026", status: "Approved" },
  { id: 3, name: "GitHub", type: "Source control / CI", tier: "High", dpa: true, soc2: true, review: "Feb 2026", status: "Approved" },
  { id: 4, name: "Datadog", type: "Monitoring & logs", tier: "High", dpa: true, soc2: true, review: "Apr 2026", status: "Approved" },
  { id: 5, name: "Postmark", type: "Transactional email", tier: "Medium", dpa: true, soc2: false, review: "Overdue", status: "Review needed" },
  { id: 6, name: "Kandji", type: "Device management", tier: "High", dpa: true, soc2: true, review: "May 2026", status: "Approved" },
];

const seedPeople = [
  { id: 1, name: "Riya Mehta", role: "Head of IT", bgCheck: true, training: true, mdm: true, mfa: true },
  { id: 2, name: "Arjun Shah", role: "Infrastructure Lead", bgCheck: true, training: true, mdm: true, mfa: true },
  { id: 3, name: "Priya Nair", role: "Compliance Manager", bgCheck: true, training: true, mdm: true, mfa: true },
  { id: 4, name: "Sanjay Iyer", role: "IT Administrator", bgCheck: true, training: false, mdm: true, mfa: true },
  { id: 5, name: "Neha Kulkarni", role: "Backend Engineer", bgCheck: true, training: true, mdm: true, mfa: true },
  { id: 6, name: "Dev Patel", role: "Frontend Engineer", bgCheck: true, training: false, mdm: false, mfa: true },
  { id: 7, name: "Ananya Rao", role: "Product Designer", bgCheck: true, training: true, mdm: true, mfa: true },
  { id: 8, name: "Kabir Singh", role: "Sales Lead", bgCheck: false, training: false, mdm: true, mfa: true },
];

const seedIntegrations = [
  { id: "aws", name: "AWS", icon: Cloud, desc: "Cloud config, encryption, network & logging checks", connected: true, checks: 9 },
  { id: "okta", name: "Okta", icon: KeyRound, desc: "MFA, SSO, provisioning & access reviews", connected: true, checks: 6 },
  { id: "github", name: "GitHub", icon: GitBranch, desc: "Branch protection, code review, secret scanning", connected: true, checks: 5 },
  { id: "kandji", name: "Kandji MDM", icon: Laptop, desc: "Disk encryption, screen lock, endpoint agents", connected: true, checks: 4 },
  { id: "hris", name: "HRIS (Keka)", icon: Users, desc: "Onboarding, offboarding & background checks", connected: true, checks: 3 },
  { id: "datadog", name: "Datadog", icon: Activity, desc: "Uptime, alerting & log retention evidence", connected: false, checks: 4 },
  { id: "gcp", name: "Google Cloud", icon: Server, desc: "GCP asset & IAM configuration checks", connected: false, checks: 8 },
  { id: "snowflake", name: "Snowflake", icon: Database, desc: "Data warehouse access & masking policies", connected: false, checks: 3 },
];

const scanMessages = [
  { icon: "aws", text: "AWS · scanned 148 resources across 3 regions" },
  { icon: "okta", text: "Okta · verified MFA on 84/84 active accounts" },
  { icon: "github", text: "GitHub · branch protection verified on 12 repos" },
  { icon: "kandji", text: "Kandji · 61 devices reporting, encryption verified" },
  { icon: "hris", text: "HRIS · no unprocessed offboarding events" },
];

/* ------------------------------ helpers --------------------------------- */

const ago = (ts) => {
  const s = Math.max(1, Math.floor((Date.now() - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
};

const statusMeta = {
  pass: { label: "Passing", color: T.pass, soft: T.passSoft, Icon: CheckCircle2 },
  warn: { label: "Needs attention", color: T.warn, soft: T.warnSoft, Icon: Clock },
  fail: { label: "Failing", color: T.fail, soft: T.failSoft, Icon: XCircle },
};

const Pill = ({ status, small }) => {
  const m = statusMeta[status];
  return (
    <span className="inline-flex items-center gap-1 rounded-full font-medium"
      style={{ background: m.soft, color: m.color, fontSize: small ? 11 : 12, padding: small ? "2px 8px" : "3px 10px", fontFamily: T.mono }}>
      <m.Icon size={small ? 11 : 13} /> {m.label}
    </span>
  );
};

const Card = ({ children, className = "", style = {} }) => (
  <div className={`rounded-xl ${className}`} style={{ background: T.panel, border: `1px solid ${T.line}`, ...style }}>
    {children}
  </div>
);

const SectionTitle = ({ children, sub }) => (
  <div className="mb-4">
    <h2 style={{ fontFamily: T.display, fontSize: 22, fontWeight: 600, color: T.ink, letterSpacing: "-0.01em" }}>{children}</h2>
    {sub && <p style={{ color: T.muted, fontSize: 13, marginTop: 2 }}>{sub}</p>}
  </div>
);

/* --------------------------- score gauge -------------------------------- */

const ScoreGauge = ({ score }) => {
  const r = 64, c = 2 * Math.PI * r;
  const col = score >= 85 ? T.pass : score >= 70 ? T.warn : T.fail;
  return (
    <svg viewBox="0 0 160 160" width="150" height="150" role="img" aria-label={`Security score ${score} of 100`}>
      <circle cx="80" cy="80" r={r} fill="none" stroke={T.line} strokeWidth="11" />
      <circle cx="80" cy="80" r={r} fill="none" stroke={col} strokeWidth="11" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)}
        transform="rotate(-90 80 80)" style={{ transition: "stroke-dashoffset 1s ease, stroke 1s ease" }} />
      <text x="80" y="76" textAnchor="middle" style={{ fontFamily: T.display, fontWeight: 700, fontSize: 34, fill: T.ink }}>{score}</text>
      <text x="80" y="98" textAnchor="middle" style={{ fontFamily: T.mono, fontSize: 10, fill: T.muted, letterSpacing: "0.08em" }}>SECURITY SCORE</text>
    </svg>
  );
};

/* ============================== APP ====================================== */

export default function AegisGrid() {
  const [tab, setTab] = useState("dashboard");
  const [publicView, setPublicView] = useState(false);
  const [controls, setControls] = useState(seedControls);
  const [risks, setRisks] = useState(seedRisks);
  const [vendors] = useState(seedVendors);
  const [people] = useState(seedPeople);
  const [integrations, setIntegrations] = useState(seedIntegrations);
  const [feed, setFeed] = useState([
    { t: Date.now() - 8000, msg: "Okta · verified MFA on 84/84 active accounts", kind: "pass" },
    { t: Date.now() - 21000, msg: "AWS · IN-02 failed: sg-09ac allows 0.0.0.0/0 on :22", kind: "fail" },
    { t: Date.now() - 40000, msg: "GitHub · branch protection verified on 12 repos", kind: "pass" },
  ]);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [fwFilter, setFwFilter] = useState("all");
  const [tick, setTick] = useState(0);
  const feedRef = useRef(null);

  /* --- continuous monitoring simulation --- */
  useEffect(() => {
    const iv = setInterval(() => {
      setTick((x) => x + 1);
      setControls((prev) => {
        const next = [...prev];
        const i = Math.floor(Math.random() * next.length);
        const ctl = { ...next[i], lastChecked: Date.now() };
        // small chance a warn/fail self-heals or a pass degrades
        const roll = Math.random();
        let evt = null;
        if (ctl.status !== "pass" && roll < 0.30) {
          ctl.status = "pass";
          evt = { msg: `${ctl.src} · ${ctl.id} remediated: ${ctl.name}`, kind: "pass" };
        } else if (ctl.status === "pass" && roll > 0.985) {
          ctl.status = "warn";
          evt = { msg: `${ctl.src} · ${ctl.id} drift detected: ${ctl.name}`, kind: "fail" };
        }
        next[i] = ctl;
        if (evt) setFeed((f) => [{ t: Date.now(), ...evt }, ...f].slice(0, 30));
        else if (Math.random() < 0.5) {
          const m = scanMessages[Math.floor(Math.random() * scanMessages.length)];
          setFeed((f) => [{ t: Date.now(), msg: m.text, kind: "scan" }, ...f].slice(0, 30));
        }
        return next;
      });
    }, 4000);
    return () => clearInterval(iv);
  }, []);

  const counts = useMemo(() => {
    const c = { pass: 0, warn: 0, fail: 0 };
    controls.forEach((x) => c[x.status]++);
    return c;
  }, [controls]);

  const score = useMemo(() => {
    const total = controls.length;
    return Math.round(((counts.pass + counts.warn * 0.5) / total) * 100);
  }, [counts, controls.length]);

  const fwProgress = (fwId) => {
    const set = controls.filter((c) => c.fw.includes(fwId));
    const done = set.filter((c) => c.status === "pass").length;
    return { done, total: set.length, pct: Math.round((done / set.length) * 100) };
  };

  const runTest = (id) => {
    setControls((prev) => prev.map((c) => {
      if (c.id !== id) return c;
      const healed = c.status !== "pass" && Math.random() < 0.6;
      const status = healed ? "pass" : c.status;
      setFeed((f) => [{ t: Date.now(), msg: `Manual re-test · ${c.id} → ${statusMeta[status].label}`, kind: status === "pass" ? "pass" : "fail" }, ...f].slice(0, 30));
      return { ...c, status, lastChecked: Date.now() };
    }));
  };

  const toggleIntegration = (id) => setIntegrations((prev) => prev.map((x) => x.id === id ? { ...x, connected: !x.connected } : x));

  /* ============================ PUBLIC TRUST CENTER ====================== */
  if (publicView) {
    const catRows = CATEGORIES.map((cat) => {
      const set = controls.filter((c) => c.cat === cat);
      const ok = set.filter((c) => c.status === "pass").length;
      return { cat, ok, total: set.length };
    });
    const allOk = counts.fail === 0;
    return (
      <div style={{ minHeight: "100vh", background: T.paper, fontFamily: T.body, color: T.ink }}>
        <style>{`@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500&family=Inter:wght@400;500;600&display=swap');`}</style>
        {/* public header */}
        <div style={{ background: T.ink, color: "#fff" }}>
          <div className="max-w-4xl mx-auto px-6 py-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span style={{ fontFamily: T.mono, fontSize: 11, letterSpacing: "0.12em", opacity: 0.7 }}>TRUST.NORTHWIND.IO — PUBLIC PAGE</span>
            </div>
            <button onClick={() => setPublicView(false)} className="flex items-center gap-1 rounded-lg px-3 py-1"
              style={{ fontFamily: T.mono, fontSize: 11, background: "rgba(255,255,255,0.12)", color: "#fff" }}>
              <ArrowLeft size={12} /> Back to admin console
            </button>
          </div>
        </div>

        <div className="max-w-4xl mx-auto px-6 py-10">
          <div className="flex items-start justify-between flex-wrap gap-6">
            <div>
              <div className="flex items-center gap-3">
                <div className="rounded-xl flex items-center justify-center" style={{ width: 46, height: 46, background: T.brand }}>
                  <ShieldCheck size={26} color="#fff" />
                </div>
                <div>
                  <h1 style={{ fontFamily: T.display, fontSize: 28, fontWeight: 700, letterSpacing: "-0.02em" }}>Northwind Labs — Trust Center</h1>
                  <p style={{ color: T.muted, fontSize: 14 }}>Live security posture, verified continuously by automated monitoring</p>
                </div>
              </div>
              <div className="mt-5 inline-flex items-center gap-2 rounded-full px-4 py-2"
                style={{ background: allOk ? T.passSoft : T.warnSoft, color: allOk ? T.pass : T.warn }}>
                <Radio size={15} className="animate-pulse" />
                <span style={{ fontFamily: T.mono, fontSize: 13, fontWeight: 500 }}>
                  {allOk ? "All monitored controls operational" : `${counts.fail} control${counts.fail > 1 ? "s" : ""} under remediation`} · updated {ago(Math.max(...controls.map(c => c.lastChecked)))}
                </span>
              </div>
            </div>
            <ScoreGauge score={score} />
          </div>

          {/* certifications */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-10">
            {FRAMEWORKS.map((f) => {
              const p = fwProgress(f.id);
              return (
                <Card key={f.id} className="p-4">
                  <div className="flex items-center gap-2">
                    <Shield size={16} color={f.color} />
                    <span style={{ fontFamily: T.display, fontWeight: 600, fontSize: 14 }}>{f.short}</span>
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 6 }}>
                    {p.pct >= 90 ? "CERTIFIED / AUDIT-READY" : "IN PROGRESS"}
                  </div>
                  <div className="mt-2 h-1.5 rounded-full" style={{ background: T.line }}>
                    <div className="h-1.5 rounded-full" style={{ width: `${p.pct}%`, background: f.color, transition: "width 0.8s ease" }} />
                  </div>
                </Card>
              );
            })}
          </div>

          {/* live control categories */}
          <div className="mt-10">
            <h2 style={{ fontFamily: T.display, fontSize: 18, fontWeight: 600 }}>Control monitoring — live</h2>
            <p style={{ color: T.muted, fontSize: 13, marginBottom: 12 }}>Each category is verified automatically against our cloud, identity, code and device systems.</p>
            <Card>
              {catRows.map((r, i) => (
                <div key={r.cat} className="flex items-center justify-between px-5 py-3.5" style={{ borderTop: i ? `1px solid ${T.line}` : "none" }}>
                  <div className="flex items-center gap-3">
                    {r.ok === r.total
                      ? <CheckCircle2 size={17} color={T.pass} />
                      : <Clock size={17} color={T.warn} />}
                    <span style={{ fontSize: 14, fontWeight: 500 }}>{r.cat}</span>
                  </div>
                  <span style={{ fontFamily: T.mono, fontSize: 12, color: r.ok === r.total ? T.pass : T.warn }}>
                    {r.ok}/{r.total} controls passing
                  </span>
                </div>
              ))}
            </Card>
          </div>

          {/* subprocessors + documents */}
          <div className="grid md:grid-cols-2 gap-4 mt-10">
            <Card className="p-5">
              <h3 style={{ fontFamily: T.display, fontWeight: 600, fontSize: 15 }}>Subprocessors</h3>
              <div className="mt-3 space-y-2">
                {vendors.filter(v => v.tier !== "Medium").map((v) => (
                  <div key={v.id} className="flex items-center justify-between" style={{ fontSize: 13 }}>
                    <span>{v.name}</span>
                    <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>{v.type}</span>
                  </div>
                ))}
              </div>
            </Card>
            <Card className="p-5">
              <h3 style={{ fontFamily: T.display, fontWeight: 600, fontSize: 15 }}>Security documents</h3>
              <div className="mt-3 space-y-2">
                {["SOC 2 Type II report", "ISO 27001 certificate", "Penetration test summary", "Information security policy"].map((d) => (
                  <button key={d} className="w-full flex items-center justify-between rounded-lg px-3 py-2 text-left"
                    style={{ border: `1px solid ${T.line}`, fontSize: 13 }}>
                    <span className="flex items-center gap-2"><FileText size={14} color={T.brand} /> {d}</span>
                    <span style={{ fontFamily: T.mono, fontSize: 11, color: T.brand }}>Request access →</span>
                  </button>
                ))}
              </div>
            </Card>
          </div>

          <p className="mt-10 text-center" style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>
            Monitored continuously by AegisGrid · {controls.length} automated controls · report generated {new Date().toLocaleDateString()}
          </p>
        </div>
      </div>
    );
  }

  /* ============================ ADMIN CONSOLE ============================ */

  const NAV = [
    { id: "dashboard", label: "Dashboard", Icon: LayoutDashboard },
    { id: "frameworks", label: "Frameworks", Icon: Shield },
    { id: "controls", label: "Controls", Icon: ListChecks },
    { id: "risks", label: "Risk register", Icon: AlertTriangle },
    { id: "vendors", label: "Vendors", Icon: Building2 },
    { id: "people", label: "People", Icon: Users },
    { id: "integrations", label: "Integrations", Icon: Plug },
    { id: "trust", label: "Trust Center", Icon: Globe },
  ];

  const filteredControls = controls.filter((c) => {
    if (filter !== "all" && c.status !== filter) return false;
    if (fwFilter !== "all" && !c.fw.includes(fwFilter)) return false;
    if (query && !(`${c.id} ${c.name} ${c.cat} ${c.src}`.toLowerCase().includes(query.toLowerCase()))) return false;
    return true;
  });

  const riskColor = (l, i) => {
    const s = l * i;
    return s >= 12 ? T.fail : s >= 6 ? T.warn : T.pass;
  };

  return (
    <div className="flex" style={{ minHeight: "100vh", background: T.paper, fontFamily: T.body, color: T.ink }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500&family=Inter:wght@400;500;600&display=swap');
        @media (prefers-reduced-motion: reduce) { .animate-pulse { animation: none; } * { transition: none !important; } }
        button:focus-visible { outline: 2px solid ${T.brand}; outline-offset: 2px; }
      `}</style>

      {/* ---------- sidebar ---------- */}
      <aside className="hidden md:flex flex-col" style={{ width: 220, background: T.ink, color: "#E8ECE9", position: "sticky", top: 0, height: "100vh" }}>
        <div className="flex items-center gap-2 px-5 py-5">
          <div className="rounded-lg flex items-center justify-center" style={{ width: 32, height: 32, background: T.brand }}>
            <ShieldCheck size={18} color="#fff" />
          </div>
          <div>
            <div style={{ fontFamily: T.display, fontWeight: 700, fontSize: 15, letterSpacing: "-0.01em" }}>AegisGrid</div>
            <div style={{ fontFamily: T.mono, fontSize: 9, opacity: 0.55, letterSpacing: "0.14em" }}>NORTHWIND LABS</div>
          </div>
        </div>
        <nav className="flex-1 px-3 space-y-1 mt-2">
          {NAV.map((n) => (
            <button key={n.id} onClick={() => setTab(n.id)}
              className="w-full flex items-center gap-3 rounded-lg px-3 py-2 text-left"
              style={{
                fontSize: 13.5, fontWeight: 500,
                background: tab === n.id ? "rgba(255,255,255,0.10)" : "transparent",
                color: tab === n.id ? "#fff" : "rgba(232,236,233,0.66)",
              }}>
              <n.Icon size={16} /> {n.label}
              {n.id === "controls" && counts.fail > 0 && (
                <span className="ml-auto rounded-full px-1.5" style={{ background: T.fail, color: "#fff", fontSize: 10, fontFamily: T.mono }}>{counts.fail}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="px-5 py-4" style={{ borderTop: "1px solid rgba(255,255,255,0.09)" }}>
          <div className="flex items-center gap-2">
            <span className="relative flex" style={{ width: 8, height: 8 }}>
              <span className="animate-pulse absolute inline-flex rounded-full" style={{ width: 8, height: 8, background: "#3DDC97", opacity: 0.6 }} />
              <span className="relative inline-flex rounded-full" style={{ width: 8, height: 8, background: "#3DDC97" }} />
            </span>
            <span style={{ fontFamily: T.mono, fontSize: 10.5, letterSpacing: "0.08em", opacity: 0.8 }}>MONITORING LIVE</span>
          </div>
          <div style={{ fontFamily: T.mono, fontSize: 10, opacity: 0.45, marginTop: 4 }}>scan cycle #{1042 + tick}</div>
        </div>
      </aside>

      {/* ---------- main ---------- */}
      <main className="flex-1 min-w-0">
        {/* top bar */}
        <div className="flex items-center justify-between px-6 py-3 flex-wrap gap-2" style={{ background: T.panel, borderBottom: `1px solid ${T.line}`, position: "sticky", top: 0, zIndex: 10 }}>
          <div className="flex items-center gap-3 md:hidden">
            <div className="rounded-lg flex items-center justify-center" style={{ width: 28, height: 28, background: T.brand }}>
              <ShieldCheck size={15} color="#fff" />
            </div>
            <select value={tab} onChange={(e) => setTab(e.target.value)} className="rounded-lg px-2 py-1" style={{ border: `1px solid ${T.line}`, fontSize: 13 }}>
              {NAV.map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}
            </select>
          </div>
          <div className="hidden md:block" style={{ fontFamily: T.mono, fontSize: 11.5, color: T.muted }}>
            {counts.pass} passing · {counts.warn} due · {counts.fail} failing — {controls.length} automated controls
          </div>
          <button onClick={() => setPublicView(true)}
            className="flex items-center gap-2 rounded-lg px-3.5 py-1.5"
            style={{ background: T.brand, color: "#fff", fontSize: 13, fontWeight: 500 }}>
            <Eye size={14} /> View public Trust Center
          </button>
        </div>

        <div className="p-6 max-w-6xl mx-auto">

          {/* ======================= DASHBOARD ======================= */}
          {tab === "dashboard" && (
            <>
              <SectionTitle sub="Real-time posture across all connected systems">Security posture</SectionTitle>
              <div className="grid lg:grid-cols-3 gap-4">
                <Card className="p-5 flex items-center gap-5">
                  <ScoreGauge score={score} />
                  <div className="space-y-2">
                    {["pass", "warn", "fail"].map((s) => (
                      <div key={s} className="flex items-center gap-2">
                        <span className="rounded-full" style={{ width: 9, height: 9, background: statusMeta[s].color }} />
                        <span style={{ fontFamily: T.mono, fontSize: 12.5 }}>{counts[s]} {statusMeta[s].label.toLowerCase()}</span>
                      </div>
                    ))}
                  </div>
                </Card>

                <Card className="p-5">
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, letterSpacing: "0.1em" }}>FRAMEWORK READINESS</div>
                  <div className="mt-3 space-y-3">
                    {FRAMEWORKS.map((f) => {
                      const p = fwProgress(f.id);
                      return (
                        <div key={f.id}>
                          <div className="flex justify-between" style={{ fontSize: 13 }}>
                            <span style={{ fontWeight: 500 }}>{f.short}</span>
                            <span style={{ fontFamily: T.mono, color: T.muted }}>{p.pct}%</span>
                          </div>
                          <div className="mt-1 h-1.5 rounded-full" style={{ background: T.line }}>
                            <div className="h-1.5 rounded-full" style={{ width: `${p.pct}%`, background: f.color, transition: "width 0.8s ease" }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </Card>

                <Card className="p-5">
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, letterSpacing: "0.1em" }}>NEEDS REMEDIATION</div>
                  <div className="mt-3 space-y-2.5">
                    {controls.filter((c) => c.status !== "pass").slice(0, 4).map((c) => (
                      <button key={c.id} onClick={() => setTab("controls")}
                        className="w-full flex items-center gap-2 rounded-lg px-2.5 py-2 text-left"
                        style={{ border: `1px solid ${T.line}` }}>
                        {c.status === "fail" ? <XCircle size={15} color={T.fail} /> : <Clock size={15} color={T.warn} />}
                        <span style={{ fontSize: 12.5, lineHeight: 1.3 }} className="flex-1">{c.name}</span>
                        <ChevronRight size={14} color={T.muted} />
                      </button>
                    ))}
                    {counts.warn + counts.fail === 0 && (
                      <div style={{ fontSize: 13, color: T.pass }}>All controls passing 🎉</div>
                    )}
                  </div>
                </Card>
              </div>

              {/* live feed */}
              <div className="grid lg:grid-cols-3 gap-4 mt-4">
                <Card className="p-5 lg:col-span-2">
                  <div className="flex items-center justify-between">
                    <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, letterSpacing: "0.1em" }}>LIVE MONITORING FEED</div>
                    <span className="flex items-center gap-1.5" style={{ fontFamily: T.mono, fontSize: 10.5, color: T.pass }}>
                      <Radio size={11} className="animate-pulse" /> streaming
                    </span>
                  </div>
                  <div ref={feedRef} className="mt-3 space-y-0 overflow-y-auto" style={{ maxHeight: 260 }}>
                    {feed.map((e, i) => (
                      <div key={e.t + "-" + i} className="flex items-start gap-2.5 py-2" style={{ borderTop: i ? `1px solid ${T.line}` : "none" }}>
                        {e.kind === "pass" && <CheckCircle2 size={14} color={T.pass} style={{ marginTop: 2 }} />}
                        {e.kind === "fail" && <XCircle size={14} color={T.fail} style={{ marginTop: 2 }} />}
                        {e.kind === "scan" && <RefreshCw size={14} color={T.muted} style={{ marginTop: 2 }} />}
                        <span className="flex-1" style={{ fontFamily: T.mono, fontSize: 12, lineHeight: 1.45 }}>{e.msg}</span>
                        <span style={{ fontFamily: T.mono, fontSize: 10.5, color: T.muted, whiteSpace: "nowrap" }}>{ago(e.t)}</span>
                      </div>
                    ))}
                  </div>
                </Card>

                <Card className="p-5">
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, letterSpacing: "0.1em" }}>QUICK STATS</div>
                  <div className="mt-3 grid grid-cols-2 gap-3">
                    {[
                      { k: "Connected systems", v: integrations.filter(i => i.connected).length },
                      { k: "Open risks", v: risks.filter(r => r.status === "Open").length },
                      { k: "Vendors tracked", v: vendors.length },
                      { k: "People compliant", v: `${people.filter(p => p.bgCheck && p.training && p.mdm && p.mfa).length}/${people.length}` },
                    ].map((s) => (
                      <div key={s.k} className="rounded-lg p-3" style={{ background: T.paper }}>
                        <div style={{ fontFamily: T.display, fontSize: 22, fontWeight: 700 }}>{s.v}</div>
                        <div style={{ fontSize: 11.5, color: T.muted }}>{s.k}</div>
                      </div>
                    ))}
                  </div>
                </Card>
              </div>
            </>
          )}

          {/* ======================= FRAMEWORKS ======================= */}
          {tab === "frameworks" && (
            <>
              <SectionTitle sub="Controls map to multiple frameworks — collect evidence once, comply everywhere">Compliance frameworks</SectionTitle>
              <div className="grid md:grid-cols-2 gap-4">
                {FRAMEWORKS.map((f) => {
                  const p = fwProgress(f.id);
                  const failing = controls.filter((c) => c.fw.includes(f.id) && c.status !== "pass");
                  return (
                    <Card key={f.id} className="p-5">
                      <div className="flex items-start justify-between">
                        <div className="flex items-center gap-3">
                          <div className="rounded-lg flex items-center justify-center" style={{ width: 40, height: 40, background: `${f.color}18` }}>
                            <Shield size={20} color={f.color} />
                          </div>
                          <div>
                            <div style={{ fontFamily: T.display, fontWeight: 600, fontSize: 16 }}>{f.name}</div>
                            <div style={{ fontSize: 12, color: T.muted }}>{f.desc}</div>
                          </div>
                        </div>
                        <span style={{ fontFamily: T.mono, fontSize: 20, fontWeight: 600, color: f.color }}>{p.pct}%</span>
                      </div>
                      <div className="mt-4 h-2 rounded-full" style={{ background: T.line }}>
                        <div className="h-2 rounded-full" style={{ width: `${p.pct}%`, background: f.color, transition: "width 0.8s ease" }} />
                      </div>
                      <div className="mt-3 flex items-center justify-between" style={{ fontFamily: T.mono, fontSize: 11.5, color: T.muted }}>
                        <span>{p.done}/{p.total} controls passing</span>
                        <span>{failing.length} to remediate</span>
                      </div>
                      {failing.length > 0 && (
                        <div className="mt-3 space-y-1.5">
                          {failing.slice(0, 3).map((c) => (
                            <div key={c.id} className="flex items-center gap-2" style={{ fontSize: 12.5 }}>
                              {c.status === "fail" ? <XCircle size={13} color={T.fail} /> : <Clock size={13} color={T.warn} />}
                              <span className="truncate">{c.id} — {c.name}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      <button onClick={() => { setTab("controls"); setFwFilter(f.id); setFilter("all"); }}
                        className="mt-4 rounded-lg px-3 py-1.5" style={{ border: `1px solid ${T.line}`, fontSize: 12.5, fontWeight: 500 }}>
                        View mapped controls →
                      </button>
                    </Card>
                  );
                })}
              </div>
            </>
          )}

          {/* ======================= CONTROLS ======================= */}
          {tab === "controls" && (
            <>
              <SectionTitle sub="Automated tests run continuously against connected systems">Control monitoring</SectionTitle>
              <div className="flex flex-wrap items-center gap-2 mb-4">
                <div className="flex items-center gap-2 rounded-lg px-3 py-1.5 flex-1 min-w-48" style={{ background: T.panel, border: `1px solid ${T.line}` }}>
                  <Search size={14} color={T.muted} />
                  <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search controls, sources, categories…"
                    className="flex-1 bg-transparent outline-none" style={{ fontSize: 13 }} />
                </div>
                {["all", "pass", "warn", "fail"].map((f) => (
                  <button key={f} onClick={() => setFilter(f)} className="rounded-lg px-3 py-1.5"
                    style={{
                      fontSize: 12.5, fontWeight: 500, fontFamily: T.mono,
                      background: filter === f ? T.ink : T.panel, color: filter === f ? "#fff" : T.muted,
                      border: `1px solid ${filter === f ? T.ink : T.line}`,
                    }}>
                    {f === "all" ? `All (${controls.length})` : `${statusMeta[f].label} (${counts[f]})`}
                  </button>
                ))}
                <select value={fwFilter} onChange={(e) => setFwFilter(e.target.value)} className="rounded-lg px-2 py-1.5"
                  style={{ border: `1px solid ${T.line}`, fontSize: 12.5, background: T.panel }}>
                  <option value="all">All frameworks</option>
                  {FRAMEWORKS.map((f) => <option key={f.id} value={f.id}>{f.short}</option>)}
                </select>
              </div>

              <Card>
                {filteredControls.map((c, i) => (
                  <div key={c.id} className="flex items-center gap-3 px-4 py-3 flex-wrap" style={{ borderTop: i ? `1px solid ${T.line}` : "none" }}>
                    <span style={{ fontFamily: T.mono, fontSize: 11.5, color: T.muted, width: 46 }}>{c.id}</span>
                    <div className="flex-1 min-w-52">
                      <div style={{ fontSize: 13.5, fontWeight: 500 }}>{c.name}</div>
                      <div className="flex items-center gap-2 mt-0.5 flex-wrap">
                        <span style={{ fontFamily: T.mono, fontSize: 10.5, color: T.muted }}>{c.cat} · via {c.src} · owner {c.owner}</span>
                        {c.fw.map((f) => (
                          <span key={f} className="rounded px-1.5" style={{ fontSize: 9.5, fontFamily: T.mono, background: T.brandSoft, color: T.brand }}>
                            {FRAMEWORKS.find((x) => x.id === f).short}
                          </span>
                        ))}
                      </div>
                    </div>
                    <span style={{ fontFamily: T.mono, fontSize: 10.5, color: T.muted }}>checked {ago(c.lastChecked)}</span>
                    <Pill status={c.status} small />
                    <button onClick={() => runTest(c.id)} className="flex items-center gap-1 rounded-lg px-2.5 py-1"
                      style={{ border: `1px solid ${T.line}`, fontSize: 11.5, fontWeight: 500 }}>
                      <RefreshCw size={11} /> Re-test
                    </button>
                  </div>
                ))}
                {filteredControls.length === 0 && (
                  <div className="p-8 text-center" style={{ color: T.muted, fontSize: 13 }}>No controls match this filter. Clear the search or choose another status.</div>
                )}
              </Card>
            </>
          )}

          {/* ======================= RISKS ======================= */}
          {tab === "risks" && (
            <>
              <SectionTitle sub="Score, track and treat organizational risks">Risk register</SectionTitle>
              <div className="grid lg:grid-cols-3 gap-4">
                <Card className="p-5">
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, letterSpacing: "0.1em" }}>RISK MATRIX (LIKELIHOOD × IMPACT)</div>
                  <div className="mt-3 grid grid-cols-5 gap-1">
                    {[5, 4, 3, 2, 1].map((imp) =>
                      [1, 2, 3, 4, 5].map((lik) => {
                        const here = risks.filter((r) => r.likelihood === lik && r.impact === imp);
                        return (
                          <div key={`${lik}-${imp}`} className="rounded flex items-center justify-center"
                            style={{
                              height: 34, fontFamily: T.mono, fontSize: 12, fontWeight: 600,
                              background: `${riskColor(lik, imp)}${here.length ? "" : "22"}`,
                              color: here.length ? "#fff" : "transparent",
                            }}
                            title={here.map((r) => r.title).join(", ")}>
                            {here.length || "·"}
                          </div>
                        );
                      })
                    )}
                  </div>
                  <div className="flex justify-between mt-1" style={{ fontFamily: T.mono, fontSize: 9.5, color: T.muted }}>
                    <span>← low likelihood</span><span>high →</span>
                  </div>
                </Card>

                <div className="lg:col-span-2 space-y-3">
                  {risks.map((r) => (
                    <Card key={r.id} className="p-4">
                      <div className="flex items-start justify-between gap-3 flex-wrap">
                        <div className="flex-1 min-w-56">
                          <div style={{ fontSize: 14, fontWeight: 600 }}>{r.title}</div>
                          <div style={{ fontSize: 12.5, color: T.muted, marginTop: 3 }}>{r.treatment}</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="rounded-full px-2.5 py-1" style={{
                            fontFamily: T.mono, fontSize: 11, fontWeight: 600, color: "#fff",
                            background: riskColor(r.likelihood, r.impact),
                          }}>
                            L{r.likelihood} × I{r.impact} = {r.likelihood * r.impact}
                          </span>
                          <span className="rounded-full px-2.5 py-1" style={{
                            fontFamily: T.mono, fontSize: 11,
                            background: r.status === "Open" ? T.failSoft : r.status === "Mitigating" ? T.warnSoft : T.passSoft,
                            color: r.status === "Open" ? T.fail : r.status === "Mitigating" ? T.warn : T.pass,
                          }}>{r.status}</span>
                        </div>
                      </div>
                      <div className="mt-2 flex items-center justify-between">
                        <span style={{ fontFamily: T.mono, fontSize: 10.5, color: T.muted }}>Owner: {r.owner}</span>
                        {r.status !== "Accepted" && (
                          <button onClick={() => setRisks((p) => p.map((x) => x.id === r.id ? { ...x, status: x.status === "Open" ? "Mitigating" : "Accepted" } : x))}
                            className="rounded-lg px-2.5 py-1" style={{ border: `1px solid ${T.line}`, fontSize: 11.5, fontWeight: 500 }}>
                            {r.status === "Open" ? "Start mitigation" : "Mark treated"}
                          </button>
                        )}
                      </div>
                    </Card>
                  ))}
                </div>
              </div>
            </>
          )}

          {/* ======================= VENDORS ======================= */}
          {tab === "vendors" && (
            <>
              <SectionTitle sub="Third-party risk management and subprocessor tracking">Vendor risk</SectionTitle>
              <Card>
                <div className="hidden md:grid px-4 py-2.5" style={{ gridTemplateColumns: "2fr 1.4fr 0.9fr 0.7fr 0.7fr 1fr 1.1fr", fontFamily: T.mono, fontSize: 10.5, color: T.muted, letterSpacing: "0.08em" }}>
                  <span>VENDOR</span><span>TYPE</span><span>TIER</span><span>DPA</span><span>SOC 2</span><span>NEXT REVIEW</span><span>STATUS</span>
                </div>
                {vendors.map((v, i) => (
                  <div key={v.id} className="grid grid-cols-2 md:grid-cols-none px-4 py-3 gap-y-1 items-center"
                    style={{ borderTop: `1px solid ${T.line}`, gridTemplateColumns: window.innerWidth >= 768 ? "2fr 1.4fr 0.9fr 0.7fr 0.7fr 1fr 1.1fr" : undefined }}>
                    <span style={{ fontSize: 13.5, fontWeight: 600 }}>{v.name}</span>
                    <span style={{ fontSize: 12.5, color: T.muted }}>{v.type}</span>
                    <span style={{ fontFamily: T.mono, fontSize: 11.5, color: v.tier === "Critical" ? T.fail : v.tier === "High" ? T.warn : T.muted }}>{v.tier}</span>
                    <span>{v.dpa ? <CheckCircle2 size={15} color={T.pass} /> : <XCircle size={15} color={T.fail} />}</span>
                    <span>{v.soc2 ? <CheckCircle2 size={15} color={T.pass} /> : <XCircle size={15} color={T.fail} />}</span>
                    <span style={{ fontFamily: T.mono, fontSize: 11.5, color: v.review === "Overdue" ? T.fail : T.muted }}>{v.review}</span>
                    <span>
                      <span className="rounded-full px-2 py-0.5" style={{
                        fontFamily: T.mono, fontSize: 10.5,
                        background: v.status === "Approved" ? T.passSoft : T.warnSoft,
                        color: v.status === "Approved" ? T.pass : T.warn,
                      }}>{v.status}</span>
                    </span>
                  </div>
                ))}
              </Card>
            </>
          )}

          {/* ======================= PEOPLE ======================= */}
          {tab === "people" && (
            <>
              <SectionTitle sub="Onboarding security requirements, tracked automatically from HRIS + MDM + IdP">People compliance</SectionTitle>
              <Card>
                <div className="hidden md:grid px-4 py-2.5" style={{ gridTemplateColumns: "1.6fr 1.4fr 1fr 1fr 1fr 1fr", fontFamily: T.mono, fontSize: 10.5, color: T.muted, letterSpacing: "0.08em" }}>
                  <span>EMPLOYEE</span><span>ROLE</span><span>BG CHECK</span><span>TRAINING</span><span>MDM</span><span>MFA</span>
                </div>
                {people.map((p) => {
                  const Check = ({ ok }) => ok
                    ? <CheckCircle2 size={15} color={T.pass} />
                    : <span className="flex items-center gap-1"><XCircle size={15} color={T.fail} /><span className="md:hidden" style={{ fontSize: 11, color: T.fail }}>missing</span></span>;
                  return (
                    <div key={p.id} className="grid grid-cols-3 md:grid-cols-none px-4 py-3 gap-y-1 items-center"
                      style={{ borderTop: `1px solid ${T.line}`, gridTemplateColumns: window.innerWidth >= 768 ? "1.6fr 1.4fr 1fr 1fr 1fr 1fr" : undefined }}>
                      <span className="col-span-3 md:col-span-1" style={{ fontSize: 13.5, fontWeight: 600 }}>{p.name}</span>
                      <span className="col-span-3 md:col-span-1" style={{ fontSize: 12.5, color: T.muted }}>{p.role}</span>
                      <Check ok={p.bgCheck} /><Check ok={p.training} /><Check ok={p.mdm} /><Check ok={p.mfa} />
                    </div>
                  );
                })}
              </Card>
              <p className="mt-3" style={{ fontFamily: T.mono, fontSize: 11.5, color: T.muted }}>
                {people.filter((p) => !(p.bgCheck && p.training && p.mdm && p.mfa)).length} people have outstanding requirements — reminders sent automatically every Monday.
              </p>
            </>
          )}

          {/* ======================= INTEGRATIONS ======================= */}
          {tab === "integrations" && (
            <>
              <SectionTitle sub="Connect your stack — each integration powers automated evidence collection">Integrations</SectionTitle>
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                {integrations.map((it) => (
                  <Card key={it.id} className="p-5 flex flex-col">
                    <div className="flex items-center gap-3">
                      <div className="rounded-lg flex items-center justify-center" style={{ width: 38, height: 38, background: it.connected ? T.brandSoft : T.paper }}>
                        <it.icon size={19} color={it.connected ? T.brand : T.muted} />
                      </div>
                      <div>
                        <div style={{ fontFamily: T.display, fontWeight: 600, fontSize: 15 }}>{it.name}</div>
                        <div style={{ fontFamily: T.mono, fontSize: 10.5, color: it.connected ? T.pass : T.muted }}>
                          {it.connected ? `● Connected · synced ${ago(Date.now() - (tick % 5) * 30000 - 45000)}` : "○ Not connected"}
                        </div>
                      </div>
                    </div>
                    <p className="mt-3 flex-1" style={{ fontSize: 12.5, color: T.muted, lineHeight: 1.5 }}>{it.desc}</p>
                    <div className="mt-3 flex items-center justify-between">
                      <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>{it.checks} automated checks</span>
                      <button onClick={() => toggleIntegration(it.id)} className="rounded-lg px-3 py-1.5"
                        style={{
                          fontSize: 12, fontWeight: 500,
                          background: it.connected ? "transparent" : T.brand,
                          color: it.connected ? T.muted : "#fff",
                          border: `1px solid ${it.connected ? T.line : T.brand}`,
                        }}>
                        {it.connected ? "Disconnect" : "Connect"}
                      </button>
                    </div>
                  </Card>
                ))}
              </div>
            </>
          )}

          {/* ======================= TRUST CENTER (admin side) ======================= */}
          {tab === "trust" && (
            <>
              <SectionTitle sub="Your customer-facing page — live posture, certifications, subprocessors and documents">Trust Center</SectionTitle>
              <Card className="p-6">
                <div className="flex items-start gap-4 flex-wrap">
                  <div className="rounded-xl flex items-center justify-center" style={{ width: 52, height: 52, background: T.brandSoft }}>
                    <Globe size={26} color={T.brand} />
                  </div>
                  <div className="flex-1 min-w-60">
                    <div style={{ fontFamily: T.display, fontWeight: 600, fontSize: 17 }}>trust.northwind.io</div>
                    <p style={{ fontSize: 13, color: T.muted, marginTop: 4, lineHeight: 1.55 }}>
                      Your Trust Center is <b style={{ color: T.pass }}>published and live</b>. It shows customers your real-time
                      security score, control monitoring by category, framework readiness, subprocessor list, and gated
                      security documents — all updated automatically from your monitoring pipeline. When a customer requests
                      a document, they sign an NDA click-through and you get an approval notification.
                    </p>
                    <div className="mt-4 flex items-center gap-2 flex-wrap">
                      <button onClick={() => setPublicView(true)} className="flex items-center gap-2 rounded-lg px-4 py-2"
                        style={{ background: T.brand, color: "#fff", fontSize: 13, fontWeight: 500 }}>
                        <Eye size={14} /> Preview as customer
                      </button>
                      <button className="flex items-center gap-2 rounded-lg px-4 py-2" style={{ border: `1px solid ${T.line}`, fontSize: 13, fontWeight: 500 }}>
                        <Download size={14} /> Export posture report (PDF)
                      </button>
                    </div>
                  </div>
                  <div className="rounded-lg p-4" style={{ background: T.paper, minWidth: 180 }}>
                    <div style={{ fontFamily: T.mono, fontSize: 10.5, color: T.muted, letterSpacing: "0.08em" }}>LAST 30 DAYS</div>
                    <div className="mt-2 space-y-1.5" style={{ fontSize: 12.5 }}>
                      <div className="flex justify-between"><span>Page views</span><b style={{ fontFamily: T.mono }}>1,284</b></div>
                      <div className="flex justify-between"><span>Report requests</span><b style={{ fontFamily: T.mono }}>37</b></div>
                      <div className="flex justify-between"><span>NDAs signed</span><b style={{ fontFamily: T.mono }}>29</b></div>
                    </div>
                  </div>
                </div>
              </Card>
              <p className="mt-4" style={{ fontFamily: T.mono, fontSize: 11.5, color: T.muted }}>
                Tip: share this link in security questionnaires and sales cycles — most buyer questions are answered before they're asked.
              </p>
            </>
          )}
        </div>
      </main>
    </div>
  );
}

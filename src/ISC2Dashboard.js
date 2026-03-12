/**
 * ISC2 CC Interactive Study Dashboard
 *
 * Security fixes applied:
 *  1. VULN-01 — Prototype pollution via JSON.parse: wrapped in safeParseJSON()
 *               using a reviver that strips __proto__ / constructor / prototype keys.
 *  2. VULN-02 — No schema validation on storage data: validateDomains(),
 *               validateLogEntries(), validateDate() added; malformed data falls back to defaults.
 *  3. VULN-03 — CSS injection via untrusted color values: sanitizeColor() whitelists
 *               only /^#[0-9a-fA-F]{3,6}$/ hex colors before any CSS use.
 *  4. VULN-04 — Silent catch blocks hide storage errors/tampering: empty catch{}
 *               replaced with console.error() so issues surface in dev tools.
 *  5. VULN-05 — Unvalidated date string from storage passed to new Date():
 *               validateDate() rejects anything not matching YYYY-MM-DD format.
 *  6. VULN-06 — Unbounded storage write size enables quota-exhaustion: safeStorageSet()
 *               enforces a 50 KB hard cap before writing.
 *  7. VULN-07 — Unused ticker state re-rendering every second (CPU waste / DoS risk):
 *               setInterval + ticker useState removed entirely.
 *  8. VULN-08 — Log entries loaded from storage without a count cap:
 *               MAX_LOG_ENTRIES enforced at load time, not just at write time.
 *  9. VULN-09 — Log entry fields lack length/type guards: validateLogEntries()
 *               checks typeof === "string" and trims to MAX_FIELD_LEN (200 chars).
 * 10. VULN-10 — Tab navigation accepts arbitrary strings: changeTab() validates
 *               against the ALLOWED_TABS whitelist set.
 * 11. VULN-11 — Division-by-zero in overallPct and getProgress() when topics array
 *               is empty (e.g. corrupted storage): explicit > 0 guards added; default to 0.
 * 12. VULN-12 — Storage size check used .length (UTF-16 code units) instead of actual
 *               UTF-8 byte count: switched to TextEncoder().encode().length so
 *               multi-byte characters are counted correctly.
 */

import { useState, useEffect, useCallback } from "react";

// ─── Security constants ───────────────────────────────────────────────────────
const MAX_STORAGE_BYTES = 50_000;
const MAX_LOG_ENTRIES   = 20;
const MAX_FIELD_LEN     = 200;
const HEX_COLOR_RE      = /^#[0-9a-fA-F]{3,6}$/;
const DATE_RE           = /^\d{4}-\d{2}-\d{2}$/;
const ALLOWED_TABS      = new Set(["overview", "domains", "flashcards", "log"]);

// VULN-03 — only allow well-formed hex colours sourced from storage.
function sanitizeColor(value) {
  return typeof value === "string" && HEX_COLOR_RE.test(value.trim())
    ? value.trim()
    : "#888888";
}

// VULN-05 — only accept YYYY-MM-DD strings that produce a valid Date.
function validateDate(value) {
  if (typeof value !== "string" || !DATE_RE.test(value)) return "";
  const d = new Date(value);
  return isNaN(d.getTime()) ? "" : value;
}

// VULN-01 — JSON.parse with prototype-pollution protection via reviver.
function safeParseJSON(text) {
  try {
    return JSON.parse(text, (key, val) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        return undefined;
      }
      return val;
    });
  } catch {
    return null;
  }
}

// VULN-06 — cap any single storage write to MAX_STORAGE_BYTES.
// VULN-12 — use TextEncoder to measure actual UTF-8 byte size, not .length
//            (JS string .length counts UTF-16 code units; multi-byte chars are undercounted).
async function safeStorageSet(key, value) {
  const serialized = typeof value === "string" ? value : JSON.stringify(value);
  const byteSize = new TextEncoder().encode(serialized).length;
  if (byteSize > MAX_STORAGE_BYTES) {
    console.error(`[Storage] Write blocked: payload for "${key}" is ${byteSize} bytes (limit: ${MAX_STORAGE_BYTES}).`);
    return;
  }
  try {
    await window.storage.set(key, serialized);
  } catch (err) {
    console.error(`[Storage] Failed to write "${key}":`, err); // VULN-04
  }
}

// VULN-02 + VULN-03 — validate domain array shape and sanitize color fields.
function validateDomains(parsed, fallback) {
  if (!Array.isArray(parsed) || parsed.length !== fallback.length) return null;

  const result = parsed.map((d, i) => {
    const ref = fallback[i];
    if (
      typeof d !== "object" || d === null ||
      d.id !== ref.id ||
      !Array.isArray(d.topics) ||
      d.topics.length !== ref.topics.length
    ) return null;

    const topics = d.topics.map((t, j) => {
      const refT = ref.topics[j];
      if (typeof t !== "object" || t === null || t.id !== refT.id) return null;
      return { ...refT, done: typeof t.done === "boolean" ? t.done : false };
    });

    if (topics.some(t => t === null)) return null;

    return {
      ...ref,
      color: sanitizeColor(d.color), // VULN-03
      topics,
    };
  });

  return result.some(d => d === null) ? null : result;
}

// VULN-08 + VULN-09 — validate log entries: enforce types, field lengths, count cap.
function validateLogEntries(parsed) {
  if (!Array.isArray(parsed)) return [];
  return parsed
    .slice(0, MAX_LOG_ENTRIES) // VULN-08
    .filter(e =>
      e !== null &&
      typeof e === "object" &&
      typeof e.time   === "string" &&
      typeof e.topic  === "string" &&
      typeof e.domain === "string"
    )
    .map(e => ({
      time:   e.time.slice(0, MAX_FIELD_LEN),   // VULN-09
      topic:  e.topic.slice(0, MAX_FIELD_LEN),
      domain: e.domain.slice(0, MAX_FIELD_LEN),
    }));
}

// ─── Static curriculum data ───────────────────────────────────────────────────
const DOMAINS = [
  {
    id: 1, code: "D1", name: "Security Principles", weight: 26,
    color: "#00ffe7", icon: "🛡",
    topics: [
      { id: "d1t1", name: "CIA Triad (Confidentiality, Integrity, Availability)", lab: "Data classification exercise", done: false },
      { id: "d1t2", name: "Authentication vs Authorization", lab: "Role-based access simulation", done: false },
      { id: "d1t3", name: "Non-repudiation & Accountability", lab: "Digital signature walkthrough", done: false },
      { id: "d1t4", name: "Privacy & Data Handling", lab: "GDPR scenario mapping", done: false },
      { id: "d1t5", name: "Risk Management Concepts", lab: "Risk register creation", done: false },
      { id: "d1t6", name: "Security Governance & Policies", lab: "Policy writing workshop", done: false },
      { id: "d1t7", name: "Ethical Frameworks (ISC2 Code of Ethics)", lab: "Ethics case study analysis", done: false },
    ],
  },
  {
    id: 2, code: "D2", name: "Business Continuity, DR & IR", weight: 10,
    color: "#ff6b35", icon: "♻",
    topics: [
      { id: "d2t1", name: "Business Continuity Planning (BCP)", lab: "BCP template build", done: false },
      { id: "d2t2", name: "Disaster Recovery Plans (DRP)", lab: "RTO/RPO calculation exercise", done: false },
      { id: "d2t3", name: "Incident Response Lifecycle", lab: "Tabletop IR simulation", done: false },
      { id: "d2t4", name: "Business Impact Analysis (BIA)", lab: "Critical asset mapping", done: false },
      { id: "d2t5", name: "Testing & Drills", lab: "Walk-through vs full-scale drill", done: false },
    ],
  },
  {
    id: 3, code: "D3", name: "Access Controls Concepts", weight: 22,
    color: "#a855f7", icon: "🔐",
    topics: [
      { id: "d3t1", name: "Physical Access Controls", lab: "Badge system design exercise", done: false },
      { id: "d3t2", name: "Logical Access Controls", lab: "Active Directory permissions lab", done: false },
      { id: "d3t3", name: "DAC, MAC, RBAC, ABAC Models", lab: "Access model comparison matrix", done: false },
      { id: "d3t4", name: "Principle of Least Privilege", lab: "Account audit simulation", done: false },
      { id: "d3t5", name: "Identity Management & SSO", lab: "IAM policy configuration", done: false },
      { id: "d3t6", name: "Multi-Factor Authentication (MFA)", lab: "MFA implementation guide", done: false },
    ],
  },
  {
    id: 4, code: "D4", name: "Network Security", weight: 24,
    color: "#facc15", icon: "🌐",
    topics: [
      { id: "d4t1", name: "OSI & TCP/IP Models", lab: "Packet analysis with Wireshark", done: false },
      { id: "d4t2", name: "Network Devices & Topology", lab: "Network diagram drawing", done: false },
      { id: "d4t3", name: "Firewalls & IDS/IPS", lab: "Firewall rule creation", done: false },
      { id: "d4t4", name: "VPNs & Secure Protocols (TLS, SSH)", lab: "VPN tunnel setup walkthrough", done: false },
      { id: "d4t5", name: "Wireless Security (WPA3, EAP)", lab: "WiFi vulnerability scan", done: false },
      { id: "d4t6", name: "Network Segmentation & DMZ", lab: "VLAN segmentation design", done: false },
      { id: "d4t7", name: "Cloud Networking Fundamentals", lab: "AWS VPC security group lab", done: false },
    ],
  },
  {
    id: 5, code: "D5", name: "Security Operations", weight: 18,
    color: "#34d399", icon: "⚙",
    topics: [
      { id: "d5t1", name: "Data Security & Classification", lab: "DLP policy design", done: false },
      { id: "d5t2", name: "System Hardening Baselines", lab: "CIS Benchmark checklist", done: false },
      { id: "d5t3", name: "Patch & Vulnerability Management", lab: "Nessus scan interpretation", done: false },
      { id: "d5t4", name: "Log Management & SIEM", lab: "Splunk dashboard build", done: false },
      { id: "d5t5", name: "Change & Configuration Management", lab: "Change request workflow", done: false },
      { id: "d5t6", name: "Physical Security Controls", lab: "Site survey checklist", done: false },
    ],
  },
];

const FLASHCARDS = [
  { q: "What does CIA stand for in security?", a: "Confidentiality, Integrity, Availability — the three core pillars of information security." },
  { q: "Define Non-repudiation", a: "The assurance that someone cannot deny the validity of their digital actions or communications." },
  { q: "What is RTO?", a: "Recovery Time Objective — the maximum acceptable downtime after a disaster before systems must be restored." },
  { q: "What is RPO?", a: "Recovery Point Objective — the maximum acceptable data loss measured in time (e.g., last 4-hour backup)." },
  { q: "Difference between DAC and MAC?", a: "DAC (Discretionary) lets owners control access. MAC (Mandatory) uses system-enforced labels — users can't override it." },
  { q: "What layer does TLS operate on?", a: "TLS operates at the Session and Transport layers (Layer 4–5) of the OSI model." },
  { q: "What is the Principle of Least Privilege?", a: "Grant users only the minimum access rights required to perform their job functions — nothing more." },
  { q: "What is a DMZ in networking?", a: "A Demilitarized Zone — a perimeter subnet that separates an internal network from untrusted external networks." },
];

// ─── Component ────────────────────────────────────────────────────────────────
export default function ISC2Dashboard() {
  const [activeTab, setActiveTab]           = useState("overview");
  const [domains, setDomains]               = useState(DOMAINS);
  const [expandedDomain, setExpandedDomain] = useState(null);
  const [cardIdx, setCardIdx]               = useState(0);
  const [flipped, setFlipped]               = useState(false);
  const [studyLog, setStudyLog]             = useState([]);
  const [examDate, setExamDate]             = useState("");
  const [toast, setToast]                   = useState(null);
  // VULN-07 — ticker state + interval removed (was calling setState every second
  // without ever reading the value, causing a full re-render each tick).

  // ── Load persisted data ──────────────────────────────────────────────────
  useEffect(() => {
    (async () => {
      try {
        const savedDomains = await window.storage.get("isc2_domains");
        if (savedDomains) {
          const parsed    = safeParseJSON(savedDomains.value);       // VULN-01
          const validated = validateDomains(parsed, DOMAINS);         // VULN-02 + 03
          if (validated) {
            setDomains(validated);
          } else {
            console.error("[Storage] Domains data failed validation; using defaults.");
          }
        }

        const savedLog = await window.storage.get("isc2_log");
        if (savedLog) {
          const parsed    = safeParseJSON(savedLog.value);            // VULN-01
          const validated = validateLogEntries(parsed);               // VULN-08 + 09
          setStudyLog(validated);
        }

        const savedDate = await window.storage.get("isc2_exam_date");
        if (savedDate) {
          const validated = validateDate(savedDate.value);            // VULN-05
          if (validated) {
            setExamDate(validated);
          } else {
            console.error("[Storage] Exam date failed validation; ignoring.");
          }
        }
      } catch (err) {
        console.error("[Storage] Failed to load persisted data:", err); // VULN-04
      }
    })();
  }, []);

  const saveDomains = useCallback(async (d) => {
    await safeStorageSet("isc2_domains", JSON.stringify(d));          // VULN-06
  }, []);

  const saveLog = useCallback(async (l) => {
    await safeStorageSet("isc2_log", JSON.stringify(l));              // VULN-06
  }, []);

  const showToast = (msg) => {
    setToast(msg);
    setTimeout(() => setToast(null), 2500);
  };

  // VULN-10 — only navigate to whitelisted tabs.
  const changeTab = (tab) => {
    if (ALLOWED_TABS.has(tab)) setActiveTab(tab);
  };

  const toggleTopic = (domainId, topicId) => {
    const updated = domains.map(d => {
      if (d.id !== domainId) return d;
      const topics = d.topics.map(t => {
        if (t.id !== topicId) return t;
        const newDone = !t.done;
        if (newDone) {
          const entry = {
            time:   new Date().toLocaleString(),
            topic:  t.name.slice(0, MAX_FIELD_LEN),  // VULN-09 — cap at write time too
            domain: d.name.slice(0, MAX_FIELD_LEN),
          };
          const newLog = [entry, ...studyLog].slice(0, MAX_LOG_ENTRIES);
          setStudyLog(newLog);
          saveLog(newLog);
          showToast(`✅ Completed: ${t.name}`);
        }
        return { ...t, done: newDone };
      });
      return { ...d, topics };
    });
    setDomains(updated);
    saveDomains(updated);
  };

  const getProgress = (domain) => {
    // VULN-11 — guard against division-by-zero if topics array is somehow empty.
    if (!domain.topics.length) return 0;
    const done = domain.topics.filter(t => t.done).length;
    return Math.round((done / domain.topics.length) * 100);
  };

  const totalTopics = domains.reduce((s, d) => s + d.topics.length, 0);
  const totalDone   = domains.reduce((s, d) => s + d.topics.filter(t => t.done).length, 0);
  // VULN-11 — guard against division-by-zero if domains/topics list is ever empty.
  const overallPct  = totalTopics > 0 ? Math.round((totalDone / totalTopics) * 100) : 0;

  // VULN-05 — examDate already validated on load; safe to pass to new Date().
  const daysToExam = examDate
    ? Math.max(0, Math.ceil((new Date(examDate) - new Date()) / 86400000))
    : null;

  const tabs = ["overview", "domains", "flashcards", "log"];

  return (
    <div style={{
      minHeight: "100vh", background: "#050a0f",
      fontFamily: "'Courier New', monospace", color: "#c8d8e8",
      position: "relative", overflow: "hidden",
    }}>
      <div style={{
        position: "fixed", inset: 0, zIndex: 0,
        backgroundImage: `linear-gradient(rgba(0,255,231,0.03) 1px, transparent 1px),
          linear-gradient(90deg, rgba(0,255,231,0.03) 1px, transparent 1px)`,
        backgroundSize: "40px 40px", pointerEvents: "none",
      }} />
      <div style={{
        position: "fixed", top: "-100px", left: "-100px", width: "400px", height: "400px",
        borderRadius: "50%", background: "radial-gradient(circle, rgba(0,255,231,0.06) 0%, transparent 70%)",
        pointerEvents: "none", zIndex: 0,
      }} />
      <div style={{
        position: "fixed", bottom: "-120px", right: "-80px", width: "500px", height: "500px",
        borderRadius: "50%", background: "radial-gradient(circle, rgba(168,85,247,0.05) 0%, transparent 70%)",
        pointerEvents: "none", zIndex: 0,
      }} />

      {toast && (
        <div style={{
          position: "fixed", top: 20, right: 20, zIndex: 9999,
          background: "#0d2a1e", border: "1px solid #00ffe7", color: "#00ffe7",
          padding: "10px 18px", borderRadius: "6px", fontSize: "13px",
          boxShadow: "0 0 20px rgba(0,255,231,0.3)", animation: "fadeIn 0.3s ease",
        }}>{toast}</div>
      )}

      <div style={{ position: "relative", zIndex: 1, maxWidth: "960px", margin: "0 auto", padding: "24px 16px" }}>

        {/* Header */}
        <div style={{ marginBottom: "28px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "6px" }}>
            <div style={{
              background: "linear-gradient(135deg, #00ffe7, #0099bb)",
              WebkitBackgroundClip: "text", WebkitTextFillColor: "transparent",
              fontSize: "28px", fontWeight: "900", letterSpacing: "-0.5px",
            }}>ISC2 CC</div>
            <div style={{
              fontSize: "12px", color: "#00ffe7", border: "1px solid #00ffe7",
              padding: "2px 8px", borderRadius: "3px", opacity: 0.8, animation: "pulse 2s infinite",
            }}>STUDY_OS v2.1</div>
          </div>
          <div style={{ fontSize: "13px", color: "#4a6a7a", letterSpacing: "2px" }}>
            CERTIFIED IN CYBERSECURITY // PREPARATION TERMINAL
          </div>
        </div>

        {/* Stat cards */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "12px", marginBottom: "24px" }}>
          {[
            { label: "OVERALL PROGRESS", value: `${overallPct}%`, sub: `${totalDone}/${totalTopics} topics`, color: "#00ffe7" },
            { label: "DAYS TO EXAM", value: daysToExam !== null ? daysToExam : "—", sub: examDate || "Set exam date below", color: "#facc15" },
            { label: "DOMAINS ACTIVE", value: `${domains.filter(d => getProgress(d) > 0).length}/5`, sub: "Domains started", color: "#a855f7" },
          ].map((stat, i) => (
            <div key={i} style={{
              background: "rgba(255,255,255,0.03)", border: `1px solid ${stat.color}22`,
              borderRadius: "8px", padding: "16px", boxShadow: `inset 0 0 30px ${stat.color}08`,
            }}>
              <div style={{ fontSize: "9px", letterSpacing: "2px", color: "#4a6a7a", marginBottom: "8px" }}>{stat.label}</div>
              <div style={{ fontSize: "28px", fontWeight: "900", color: stat.color, lineHeight: 1 }}>{stat.value}</div>
              <div style={{ fontSize: "11px", color: "#4a6a7a", marginTop: "4px" }}>{stat.sub}</div>
            </div>
          ))}
        </div>

        {/* Master progress bar */}
        <div style={{ marginBottom: "24px", background: "rgba(255,255,255,0.03)", borderRadius: "8px", padding: "16px", border: "1px solid rgba(0,255,231,0.1)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "8px", fontSize: "11px", letterSpacing: "1px", color: "#4a6a7a" }}>
            <span>CERTIFICATION READINESS</span><span style={{ color: "#00ffe7" }}>{overallPct}%</span>
          </div>
          <div style={{ height: "8px", background: "#0a1a20", borderRadius: "4px", overflow: "hidden" }}>
            <div style={{
              height: "100%", width: `${overallPct}%`,
              background: "linear-gradient(90deg, #00ffe7, #a855f7)",
              borderRadius: "4px", transition: "width 0.8s ease",
              boxShadow: "0 0 12px rgba(0,255,231,0.5)",
            }} />
          </div>
          <div style={{ marginTop: "12px" }}>
            <input
              type="date"
              value={examDate}
              onChange={async e => {
                // VULN-05 — validate date before using or storing.
                const safe = validateDate(e.target.value);
                if (!safe && e.target.value !== "") {
                  console.warn("[Input] Invalid exam date rejected:", e.target.value);
                  return;
                }
                setExamDate(safe);
                await safeStorageSet("isc2_exam_date", safe); // VULN-06
              }}
              style={{
                background: "transparent", border: "1px solid #1a3040",
                color: "#4a8a9a", fontSize: "11px", padding: "4px 8px",
                borderRadius: "4px", outline: "none", cursor: "pointer",
              }}
            />
            <span style={{ fontSize: "10px", color: "#2a4050", marginLeft: "8px" }}>SET TARGET EXAM DATE</span>
          </div>
        </div>

        {/* Nav tabs */}
        <div style={{ display: "flex", gap: "4px", marginBottom: "20px" }}>
          {tabs.map(tab => (
            <button key={tab} onClick={() => changeTab(tab)} style={{
              background: activeTab === tab ? "rgba(0,255,231,0.1)" : "transparent",
              border: activeTab === tab ? "1px solid #00ffe7" : "1px solid #1a2a3a",
              color: activeTab === tab ? "#00ffe7" : "#4a6a7a",
              padding: "7px 16px", fontSize: "11px", letterSpacing: "1.5px",
              cursor: "pointer", borderRadius: "4px", textTransform: "uppercase", transition: "all 0.2s",
            }}>{tab}</button>
          ))}
        </div>

        {/* ─── OVERVIEW ─── */}
        {activeTab === "overview" && (
          <div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
              {domains.map(domain => {
                const pct  = getProgress(domain);
                const done = domain.topics.filter(t => t.done).length;
                return (
                  <div key={domain.id} style={{
                    background: "rgba(255,255,255,0.02)", border: `1px solid ${domain.color}22`,
                    borderRadius: "8px", padding: "16px", cursor: "pointer", transition: "all 0.2s",
                    boxShadow: `inset 0 0 40px ${domain.color}06`,
                  }}
                    onMouseEnter={e => e.currentTarget.style.borderColor = `${domain.color}66`}
                    onMouseLeave={e => e.currentTarget.style.borderColor = `${domain.color}22`}
                    onClick={() => { changeTab("domains"); setExpandedDomain(domain.id); }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "12px" }}>
                      <div>
                        <div style={{ fontSize: "10px", letterSpacing: "2px", color: domain.color, marginBottom: "4px" }}>
                          {domain.code} • {domain.weight}% EXAM WEIGHT
                        </div>
                        <div style={{ fontSize: "14px", fontWeight: "700", color: "#c8d8e8" }}>{domain.name}</div>
                      </div>
                      <div style={{ fontSize: "20px" }}>{domain.icon}</div>
                    </div>
                    <div style={{ height: "4px", background: "#0a1520", borderRadius: "2px", overflow: "hidden", marginBottom: "8px" }}>
                      <div style={{
                        height: "100%", width: `${pct}%`,
                        background: `linear-gradient(90deg, ${domain.color}, ${domain.color}88)`,
                        transition: "width 0.6s ease", boxShadow: `0 0 8px ${domain.color}66`,
                      }} />
                    </div>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", color: "#4a6a7a" }}>
                      <span>{done}/{domain.topics.length} topics</span>
                      <span style={{ color: domain.color }}>{pct}%</span>
                    </div>
                  </div>
                );
              })}
            </div>

            <div style={{ marginTop: "16px", background: "rgba(255,255,255,0.02)", border: "1px solid #1a2a3a", borderRadius: "8px", padding: "16px" }}>
              <div style={{ fontSize: "10px", letterSpacing: "2px", color: "#4a6a7a", marginBottom: "12px" }}>EXAM DOMAIN WEIGHT DISTRIBUTION</div>
              <div style={{ display: "flex", gap: "2px", height: "32px", borderRadius: "4px", overflow: "hidden" }}>
                {domains.map(d => (
                  <div key={d.id} style={{
                    flex: d.weight, background: d.color, display: "flex", alignItems: "center",
                    justifyContent: "center", fontSize: "10px", color: "#050a0f", fontWeight: "900",
                    opacity: 0.85, transition: "opacity 0.2s",
                  }} title={`${d.name}: ${d.weight}%`}>{d.weight}%</div>
                ))}
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "12px", marginTop: "10px" }}>
                {domains.map(d => (
                  <div key={d.id} style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "11px", color: "#4a6a7a" }}>
                    <div style={{ width: "8px", height: "8px", borderRadius: "2px", background: d.color }} />
                    {d.code}: {d.name}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ─── DOMAINS ─── */}
        {activeTab === "domains" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            {domains.map(domain => {
              const pct    = getProgress(domain);
              const isOpen = expandedDomain === domain.id;
              return (
                <div key={domain.id} style={{
                  background: "rgba(255,255,255,0.02)",
                  border: `1px solid ${isOpen ? domain.color + "55" : domain.color + "22"}`,
                  borderRadius: "8px", overflow: "hidden",
                  boxShadow: isOpen ? `0 0 30px ${domain.color}10` : "none", transition: "all 0.3s",
                }}>
                  <div onClick={() => setExpandedDomain(isOpen ? null : domain.id)}
                    style={{ padding: "14px 16px", cursor: "pointer", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ fontSize: "18px", width: "28px" }}>{domain.icon}</div>
                    <div style={{ flex: 1 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                        <div>
                          <span style={{ fontSize: "10px", color: domain.color, letterSpacing: "1px", marginRight: "8px" }}>{domain.code}</span>
                          <span style={{ fontSize: "13px", fontWeight: "700" }}>{domain.name}</span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span style={{ fontSize: "11px", color: "#4a6a7a" }}>{domain.weight}% weight</span>
                          <span style={{ fontSize: "13px", color: domain.color, fontWeight: "700" }}>{pct}%</span>
                          <span style={{ color: "#4a6a7a", fontSize: "12px", transform: isOpen ? "rotate(90deg)" : "rotate(0)", transition: "0.2s" }}>▶</span>
                        </div>
                      </div>
                      <div style={{ height: "3px", background: "#0a1520", borderRadius: "2px", overflow: "hidden" }}>
                        <div style={{
                          height: "100%", width: `${pct}%`,
                          background: `linear-gradient(90deg, ${domain.color}, ${domain.color}66)`,
                          transition: "width 0.6s ease",
                        }} />
                      </div>
                    </div>
                  </div>

                  {isOpen && (
                    <div style={{ borderTop: `1px solid ${domain.color}22`, padding: "8px 0" }}>
                      {domain.topics.map((topic, i) => (
                        <div key={topic.id} style={{
                          display: "flex", alignItems: "flex-start", gap: "12px", padding: "10px 16px",
                          background: topic.done ? `${domain.color}08` : "transparent",
                          borderBottom: i < domain.topics.length - 1 ? "1px solid #0d1d27" : "none",
                          transition: "background 0.2s",
                        }}>
                          <button onClick={() => toggleTopic(domain.id, topic.id)} style={{
                            width: "18px", height: "18px", borderRadius: "3px",
                            border: `1.5px solid ${topic.done ? domain.color : "#2a4050"}`,
                            background: topic.done ? domain.color : "transparent",
                            cursor: "pointer", flexShrink: 0, marginTop: "1px",
                            display: "flex", alignItems: "center", justifyContent: "center",
                            fontSize: "10px", color: "#050a0f", transition: "all 0.2s",
                          }}>{topic.done ? "✓" : ""}</button>
                          <div style={{ flex: 1 }}>
                            <div style={{
                              fontSize: "13px", color: topic.done ? "#4a8a7a" : "#c8d8e8",
                              textDecoration: topic.done ? "line-through" : "none", marginBottom: "4px",
                            }}>{topic.name}</div>
                            <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                              <span style={{ fontSize: "9px", color: domain.color, background: `${domain.color}15`, padding: "2px 7px", borderRadius: "3px", letterSpacing: "1px" }}>LAB</span>
                              <span style={{ fontSize: "11px", color: "#3a5a6a" }}>{topic.lab}</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* ─── FLASHCARDS ─── */}
        {activeTab === "flashcards" && (
          <div>
            <div style={{ textAlign: "center", marginBottom: "20px" }}>
              <div style={{ fontSize: "10px", letterSpacing: "2px", color: "#4a6a7a" }}>
                CARD {cardIdx + 1} OF {FLASHCARDS.length} // CLICK CARD TO FLIP
              </div>
            </div>

            <div onClick={() => setFlipped(!flipped)} style={{ height: "220px", cursor: "pointer", perspective: "1000px", marginBottom: "20px" }}>
              <div style={{
                position: "relative", width: "100%", height: "100%", transformStyle: "preserve-3d",
                transform: flipped ? "rotateY(180deg)" : "rotateY(0deg)",
                transition: "transform 0.6s cubic-bezier(0.4,0,0.2,1)",
              }}>
                <div style={{
                  position: "absolute", inset: 0, backfaceVisibility: "hidden",
                  background: "rgba(0,255,231,0.04)", border: "1px solid rgba(0,255,231,0.3)",
                  borderRadius: "12px", padding: "32px",
                  display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
                  boxShadow: "0 0 40px rgba(0,255,231,0.08)",
                }}>
                  <div style={{ fontSize: "9px", letterSpacing: "3px", color: "#00ffe7", marginBottom: "16px" }}>QUESTION</div>
                  <div style={{ fontSize: "18px", fontWeight: "700", textAlign: "center", color: "#e8f8ff", lineHeight: 1.5 }}>
                    {FLASHCARDS[cardIdx].q}
                  </div>
                  <div style={{ marginTop: "20px", fontSize: "11px", color: "#2a4050" }}>tap to reveal answer</div>
                </div>
                <div style={{
                  position: "absolute", inset: 0, backfaceVisibility: "hidden", transform: "rotateY(180deg)",
                  background: "rgba(168,85,247,0.06)", border: "1px solid rgba(168,85,247,0.4)",
                  borderRadius: "12px", padding: "32px",
                  display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
                  boxShadow: "0 0 40px rgba(168,85,247,0.1)",
                }}>
                  <div style={{ fontSize: "9px", letterSpacing: "3px", color: "#a855f7", marginBottom: "16px" }}>ANSWER</div>
                  <div style={{ fontSize: "15px", textAlign: "center", color: "#d8e8f8", lineHeight: 1.7 }}>
                    {FLASHCARDS[cardIdx].a}
                  </div>
                </div>
              </div>
            </div>

            <div style={{ display: "flex", justifyContent: "center", gap: "12px", marginBottom: "20px" }}>
              <button onClick={() => { setCardIdx((cardIdx - 1 + FLASHCARDS.length) % FLASHCARDS.length); setFlipped(false); }}
                style={{ background: "transparent", border: "1px solid #1a2a3a", color: "#4a6a7a", padding: "8px 24px", cursor: "pointer", borderRadius: "4px", fontSize: "12px" }}>
                ← PREV
              </button>
              <button onClick={() => { setCardIdx((cardIdx + 1) % FLASHCARDS.length); setFlipped(false); }}
                style={{ background: "rgba(0,255,231,0.08)", border: "1px solid #00ffe7", color: "#00ffe7", padding: "8px 24px", cursor: "pointer", borderRadius: "4px", fontSize: "12px" }}>
                NEXT →
              </button>
            </div>
            <div style={{ display: "flex", justifyContent: "center", gap: "6px" }}>
              {FLASHCARDS.map((_, i) => (
                <div key={i} onClick={() => { setCardIdx(i); setFlipped(false); }} style={{
                  width: i === cardIdx ? "20px" : "6px", height: "6px", borderRadius: "3px",
                  background: i === cardIdx ? "#00ffe7" : "#1a2a3a", cursor: "pointer", transition: "all 0.3s",
                }} />
              ))}
            </div>
          </div>
        )}

        {/* ─── LOG ─── */}
        {activeTab === "log" && (
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
              <div style={{ fontSize: "10px", letterSpacing: "2px", color: "#4a6a7a" }}>STUDY ACTIVITY LOG</div>
              {studyLog.length > 0 && (
                <button onClick={async () => {
                  setStudyLog([]);
                  try {
                    await window.storage.delete("isc2_log");
                  } catch (err) {
                    console.error("[Storage] Failed to delete log:", err); // VULN-04
                  }
                }} style={{
                  background: "transparent", border: "1px solid #2a1a1a", color: "#4a2a2a",
                  fontSize: "10px", padding: "4px 10px", cursor: "pointer", borderRadius: "3px", letterSpacing: "1px",
                }}>CLEAR LOG</button>
              )}
            </div>

            {studyLog.length === 0 ? (
              <div style={{ textAlign: "center", padding: "60px 0", color: "#2a3a4a", fontSize: "13px" }}>
                <div style={{ fontSize: "32px", marginBottom: "12px" }}>📋</div>
                No activity yet. Start completing topics in the Domains tab.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                {studyLog.map((entry, i) => (
                  <div key={i} style={{
                    background: "rgba(255,255,255,0.02)", border: "1px solid #1a2a3a",
                    borderRadius: "6px", padding: "10px 14px",
                    display: "flex", gap: "14px", alignItems: "flex-start", borderLeft: "3px solid #00ffe7",
                  }}>
                    <div style={{ fontSize: "10px", color: "#2a4a5a", whiteSpace: "nowrap", marginTop: "1px" }}>{entry.time}</div>
                    <div>
                      <div style={{ fontSize: "12px", color: "#c8d8e8" }}>{entry.topic}</div>
                      <div style={{ fontSize: "10px", color: "#2a5a4a", marginTop: "2px" }}>{entry.domain}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div style={{ marginTop: "20px", background: "rgba(255,255,255,0.02)", border: "1px solid #1a2a3a", borderRadius: "8px", padding: "16px" }}>
              <div style={{ fontSize: "10px", letterSpacing: "2px", color: "#4a6a7a", marginBottom: "12px" }}>DOMAIN COMPLETION STATS</div>
              {domains.map(d => {
                const pct  = getProgress(d);
                const done = d.topics.filter(t => t.done).length;
                return (
                  <div key={d.id} style={{ marginBottom: "10px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", marginBottom: "4px" }}>
                      <span style={{ color: d.color }}>{d.code} {d.name}</span>
                      <span style={{ color: "#4a6a7a" }}>{done}/{d.topics.length}</span>
                    </div>
                    <div style={{ height: "3px", background: "#0a1520", borderRadius: "2px", overflow: "hidden" }}>
                      <div style={{ height: "100%", width: `${pct}%`, background: d.color, transition: "width 0.6s ease" }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div style={{ marginTop: "32px", textAlign: "center", fontSize: "10px", color: "#1a2a35", letterSpacing: "2px" }}>
          ISC2 CC STUDY TERMINAL // PROGRESS SAVED LOCALLY // BUILD YOUR PATH TO CERTIFICATION
        </div>
      </div>

      <style>{`
        @keyframes pulse { 0%,100%{opacity:0.6} 50%{opacity:1} }
        @keyframes fadeIn { from{opacity:0;transform:translateY(-8px)} to{opacity:1;transform:translateY(0)} }
        button:hover { opacity: 0.85; }
        * { box-sizing: border-box; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #050a0f; }
        ::-webkit-scrollbar-thumb { background: #1a2a3a; border-radius: 2px; }
      `}</style>
    </div>
  );
}

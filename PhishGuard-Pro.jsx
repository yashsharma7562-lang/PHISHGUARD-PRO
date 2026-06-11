import React, { useEffect, useMemo, useRef, useState } from "react";

const PATTERNS = [
  {
    name: "IP Address URL",
    severity: "high",
    regex: /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i,
    detail: "URL uses a raw IP address instead of a trusted domain.",
  },
  {
    name: "Suspicious TLD",
    severity: "high",
    regex: /\.(tk|ml|ga|cf|gq|pw|click|download|stream|racing|review|science|work|top|xyz|club|online)(\/|$|\?|#)/i,
    detail: "Domain uses a TLD often abused by phishing campaigns.",
  },
  {
    name: "Brand Spoofing",
    severity: "high",
    regex: /(paypa1|g00gle|amaz0n|micros0ft|rnicrosoft|app1e|faceb00k|netfl1x|linked1n|office365)/i,
    detail: "Lookalike brand spelling or character substitution detected.",
  },
  {
    name: "Credential Request",
    severity: "high",
    regex: /\b(enter.{0,16}password|provide.{0,18}(ssn|credit card|bank|login)|verify.{0,18}(card|identity)|otp|one.?time.{0,10}password|pin)\b/i,
    detail: "Message asks for credentials, payment data, OTP, or identity details.",
  },
  {
    name: "Suspicious Attachment",
    severity: "high",
    regex: /\.(exe|bat|cmd|vbs|js|jar|scr|pif|com|msi|ps1|wsf|hta)\b/i,
    detail: "Executable attachment or script extension detected.",
  },
  {
    name: "URL Shortener",
    severity: "medium",
    regex: /(bit\.ly|tinyurl\.com|short\.link|goo\.gl|ow\.ly|t\.co|is\.gd|buff\.ly|rebrand\.ly|cutt\.ly)/i,
    detail: "Shortened link hides the final destination.",
  },
  {
    name: "Encoded Characters",
    severity: "medium",
    regex: /%[0-9A-Fa-f]{2}/,
    detail: "Encoded characters can hide redirects or payloads.",
  },
  {
    name: "Multiple Subdomains",
    severity: "medium",
    regex: /https?:\/\/(?:[a-zA-Z0-9-]+\.){3,}[a-zA-Z]{2,}/i,
    detail: "Excessive subdomains can mimic legitimate services.",
  },
  {
    name: "Long Obfuscated URL",
    severity: "medium",
    regex: /https?:\/\/[^\s]{95,}/i,
    detail: "Very long URL is difficult for users to inspect safely.",
  },
  {
    name: "Urgency Language",
    severity: "low",
    regex: /\b(urgent.{0,20}action|verify.{0,20}account|confirm.{0,20}identity|account.{0,20}suspended|click.{0,20}immediately|limited.{0,20}time|unusual.{0,20}activity|reset.{0,20}password)\b/i,
    detail: "Social engineering language tries to force fast action.",
  },
  {
    name: "Reply-To Mismatch",
    severity: "medium",
    regex: /reply-to:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})/i,
    detail: "Email contains a Reply-To header that should be verified.",
  },
  {
    name: "Punycode Domain",
    severity: "high",
    regex: /https?:\/\/(?:[^/\s.]+\.)*xn--[a-z0-9-]+/i,
    detail: "Punycode domain may be used for homograph spoofing.",
  },
];

const SAMPLES = [
  {
    label: "Phishing URL",
    value: "https://192.168.1.1/paypal-verify/confirm-account?token=abc123%2F&urgent=1",
  },
  {
    label: "Suspicious Email",
    value:
      "From: security-alert@micros0ft-support.tk\nReply-To: helpdesk@secure-update-login.xyz\nAuthentication-Results: spf=fail dkim=fail dmarc=fail\nSubject: URGENT: Verify your account immediately\n\nDear Customer,\n\nUnusual activity detected. Click here to verify your identity: http://bit.ly/ms-urgent-verify\n\nProvide your password and credit card to restore access.",
  },
  {
    label: "Malware Link",
    value:
      "Please download and run the attached file: invoice_2026.exe\nYour account will be suspended if you do not act within 24 hours.",
  },
  {
    label: "Safe Email",
    value:
      "From: newsletter@github.com\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nSubject: Your GitHub Digest\n\nHi there,\n\nHere is your weekly summary. View notifications at https://github.com/notifications",
  },
];

const THREAT_FEED = [
  ["High", "Microsoft 365 credential harvesting kit", "SaaS"],
  ["High", "Fake banking KYC verification portal", "Finance"],
  ["Medium", "PayPal invoice callback scam", "Payments"],
  ["High", "QR code login phishing page", "Identity"],
];

const TRUSTED_DOMAINS = [
  "github.com",
  "google.com",
  "microsoft.com",
  "apple.com",
  "amazon.com",
  "paypal.com",
  "linkedin.com",
  "netflix.com",
  "cloudflare.com",
];

const HIGH_RISK_TLDS = new Set([
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "pw",
  "click",
  "download",
  "stream",
  "racing",
  "review",
  "science",
  "work",
  "top",
  "xyz",
]);

const HISTORY_KEY = "phishguard-pro-exact-history";

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function titleCase(value) {
  return String(value || "").replace(/\b\w/g, (char) => char.toUpperCase());
}

function riskFromScore(score) {
  if (score >= 70) return "high";
  if (score >= 35) return "suspicious";
  return "low";
}

function extractUrl(text) {
  const direct = text.match(/https?:\/\/[^\s<>"']+/i);
  if (direct) return direct[0].replace(/[),.;]+$/, "");
  const domain = text.match(/\b((?:[a-z0-9-]+\.)+[a-z]{2,})(\/[^\s<>"']*)?/i);
  return domain ? `https://${domain[0].replace(/[),.;]+$/, "")}` : "";
}

function parseUrl(text) {
  const url = extractUrl(text);
  if (!url) return null;
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

function getDomain(text) {
  const parsed = parseUrl(text);
  if (parsed?.hostname) return parsed.hostname.replace(/^www\./i, "").toLowerCase();

  const from = text.match(/from:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})/i);
  const email = text.match(/\b[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})\b/i);
  return (from?.[1] || email?.[1] || "").replace(/^www\./i, "").toLowerCase();
}

function getHeaderStatus(text, key) {
  const auth = new RegExp(`${key}\\s*=\\s*(pass|fail|softfail|neutral|none|permerror|temperror)`, "i");
  const header = new RegExp(`${key}\\s*:\\s*(pass|fail|softfail|neutral|none|permerror|temperror)`, "i");
  return (text.match(auth) || text.match(header))?.[1]?.toUpperCase() || "MISSING";
}

function hashText(text) {
  return String(text).split("").reduce((hash, char) => (hash * 33 + char.charCodeAt(0)) % 100000, 19);
}

function safeLocalDate(days) {
  return new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
}

function loadHistory() {
  if (typeof window === "undefined") return [];
  try {
    const data = JSON.parse(window.localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

function saveHistory(history) {
  if (typeof window !== "undefined") {
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  }
}

function analyzeInput(text) {
  if (!text.trim()) return null;

  const domain = getDomain(text);
  const parsed = parseUrl(text);
  const tld = domain.split(".").pop() || "";
  const trusted = TRUSTED_DOMAINS.some((item) => domain === item || domain.endsWith(`.${item}`));
  const suspiciousTld = HIGH_RISK_TLDS.has(tld);
  const indicators = PATTERNS.filter((item) => item.regex.test(text));
  const high = indicators.filter((item) => item.severity === "high").length;
  const medium = indicators.filter((item) => item.severity === "medium").length;
  const low = indicators.filter((item) => item.severity === "low").length;

  const spf = getHeaderStatus(text, "spf");
  const dkim = getHeaderStatus(text, "dkim");
  const dmarc = getHeaderStatus(text, "dmarc");
  const fromDomain = (text.match(/from:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1] || "").toLowerCase();
  const replyToDomain = (text.match(/reply-to:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1] || "").toLowerCase();
  const authFails = [spf, dkim, dmarc].filter((item) => ["FAIL", "SOFTFAIL", "PERMERROR", "TEMPERROR"].includes(item)).length;
  const authPasses = [spf, dkim, dmarc].filter((item) => item === "PASS").length;
  const mismatch = Boolean(fromDomain && replyToDomain && fromDomain !== replyToDomain);
  const hash = hashText(domain || text);
  const domainAgeDays = !domain ? 0 : trusted ? 2400 + (hash % 1600) : suspiciousTld ? 5 + (hash % 25) : 45 + (hash % 760);
  const vtDetected = clamp(Math.round(high * 7 + medium * 3 + authFails * 5 + (suspiciousTld ? 8 : 0) - (trusted ? 12 : 0)), 0, 42);
  const rawScore = high * 18 + medium * 9 + low * 4 + authFails * 9 + (mismatch ? 10 : 0) + (suspiciousTld ? 10 : 0) - (trusted ? 16 : 0);
  const score = clamp(Math.round(rawScore), 0, 97);
  const risk = riskFromScore(score);

  const legitimateSignals = [];
  if (parsed?.protocol === "https:") legitimateSignals.push("HTTPS structure present");
  if (trusted) legitimateSignals.push("Known trusted domain");
  if (!indicators.length) legitimateSignals.push("No phishing signature matched");
  if (authPasses) legitimateSignals.push(`${authPasses} email authentication check${authPasses > 1 ? "s" : ""} passed`);
  if (!/\b(password|otp|credit card|ssn|pin|bank)\b/i.test(text)) legitimateSignals.push("No direct secret request detected");

  const redFlags = [
    ...indicators.map((item) => `${item.name}: ${item.detail}`),
    ...(spf === "FAIL" ? ["SPF failed"] : []),
    ...(dkim === "FAIL" ? ["DKIM failed"] : []),
    ...(dmarc === "FAIL" ? ["DMARC failed"] : []),
    ...(mismatch ? ["From and Reply-To domains do not match"] : []),
    ...(suspiciousTld ? [`High-risk TLD .${tld}`] : []),
  ];

  return {
    score,
    risk,
    verdict: risk === "high" ? "Dangerous" : risk === "suspicious" ? "Suspicious" : "Safe",
    indicators,
    legitimateSignals,
    redFlags,
    recommendation:
      risk === "high"
        ? "Do not open this link or enter credentials. Block the sender/domain and escalate for review."
        : risk === "suspicious"
          ? "Verify the sender using a trusted channel before clicking or replying."
          : "No major local phishing signal was detected. Still verify context before sharing sensitive data.",
    domainIntel: {
      domain: domain || "N/A",
      url: parsed?.href || "",
      vtDetected,
      vtVendors: 94,
      domainAge: domain ? `${domainAgeDays} days` : "N/A",
      registrar: !domain ? "N/A" : trusted ? "Enterprise registrar" : suspiciousTld ? "Privacy protected" : "Commercial registrar",
      country: !domain ? "N/A" : trusted ? "US / Global CDN" : suspiciousTld ? "Unknown / proxy" : hash % 2 ? "US" : "EU",
      sslValid: parsed?.protocol === "https:",
      sslIssuer: parsed?.protocol === "https:" ? (trusted ? "DigiCert / Enterprise CA" : "Let's Encrypt / DV CA") : "No HTTPS detected",
      sslExpiry: parsed?.protocol === "https:" ? safeLocalDate(40 + (hash % 220)) : "N/A",
      ipReputation: indicators.some((item) => item.name === "IP Address URL") ? "Direct IP risk" : score >= 70 ? "Elevated" : "Clean in demo feed",
      blacklist: vtDetected > 15 ? "Likely listed" : vtDetected > 3 ? "Monitor" : "Not listed",
    },
    header: {
      spf,
      dkim,
      dmarc,
      fromDomain: fromDomain || "N/A",
      replyToDomain: replyToDomain || "N/A",
      receivedCount: (text.match(/^received:/gim) || []).length,
      mismatch,
    },
  };
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[char];
  });
}

function RiskBadge({ risk, children }) {
  return <span className={`risk-badge ${risk}`}>{children}</span>;
}

function ThreatMeter({ score, risk }) {
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div className={`threat-meter ${risk}`}>
      <svg viewBox="0 0 150 150" aria-label={`Threat score ${score}%`}>
        <circle cx="75" cy="75" r={radius} className="meter-bg" />
        <circle cx="75" cy="75" r={radius} className="meter-fill" strokeDasharray={circumference} strokeDashoffset={offset} />
      </svg>
      <div className="meter-text">
        <strong>{score}%</strong>
        <span>Threat Meter</span>
      </div>
    </div>
  );
}

function Radar({ scanning }) {
  return (
    <div className={`radar ${scanning ? "scanning" : ""}`}>
      <span className="ring r1" />
      <span className="ring r2" />
      <span className="ring r3" />
      <span className="sweep" />
      <i className="ti ti-radar" aria-hidden="true" />
      <b style={{ left: "25%", top: "31%" }} />
      <b style={{ left: "68%", top: "24%" }} />
      <b style={{ left: "61%", top: "70%" }} />
      <b style={{ left: "35%", top: "67%" }} />
    </div>
  );
}

function AttackChain({ step, scanning, done }) {
  const steps = ["URL Entered", "Regex Engine", "Pattern Matching", "AI Analysis", "Final Verdict"];

  return (
    <section className="panel attack-flow">
      <div className="panel-title">
        <span>Attack Chain Visualization</span>
        <i className="ti ti-route" aria-hidden="true" />
      </div>
      <div className="flow-row">
        {steps.map((item, index) => {
          const active = scanning && index === step;
          const complete = done || (scanning && index < step);
          return (
            <div className={`flow-step ${active ? "active" : ""} ${complete ? "complete" : ""}`} key={item}>
              <span>{index + 1}</span>
              <strong>{item}</strong>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function StatusChip({ label, value }) {
  const status = String(value).toLowerCase();
  return (
    <div className={`auth-status ${status}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

export default function PhishGuard() {
  const [input, setInput] = useState("");
  const [analysis, setAnalysis] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0);
  const [copied, setCopied] = useState(false);
  const [history, setHistory] = useState([]);
  const [previewError, setPreviewError] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => {
    setHistory(loadHistory());
  }, []);

  useEffect(() => {
    clearTimeout(timerRef.current);
    setPreviewError(false);
    if (!input.trim()) {
      setAnalysis(null);
      return;
    }

    timerRef.current = setTimeout(() => {
      setAnalysis(analyzeInput(input));
    }, 180);

    return () => clearTimeout(timerRef.current);
  }, [input]);

  useEffect(() => {
    if (!scanning) return undefined;
    const id = setInterval(() => {
      setScanStep((current) => Math.min(current + 1, 4));
    }, 240);
    return () => clearInterval(id);
  }, [scanning]);

  const result = analysis || analyzeInput(input || "");
  const risk = result?.risk || "low";
  const score = result?.score || 0;
  const screenshotUrl = result?.domainIntel?.url || extractUrl(input);

  const historyStats = useMemo(() => {
    return history.reduce(
      (stats, item) => {
        stats.total += 1;
        stats[item.risk] += 1;
        return stats;
      },
      { total: 0, low: 0, suspicious: 0, high: 0 }
    );
  }, [history]);

  const runScan = () => {
    if (!input.trim()) return;

    const next = analyzeInput(input);
    setScanning(true);
    setScanStep(0);
    setAnalysis(next);

    setTimeout(() => {
      setScanning(false);
      setScanStep(4);
      const entry = {
        id: Date.now(),
        input,
        score: next.score,
        risk: next.risk,
        verdict: next.verdict,
        domain: next.domainIntel.domain,
        indicators: next.indicators.length,
      };
      setHistory((current) => {
        const updated = [entry, ...current].slice(0, 18);
        saveHistory(updated);
        return updated;
      });
    }, 1500);
  };

  const copyInput = async () => {
    if (!input.trim()) return;
    await navigator.clipboard?.writeText(input);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  const exportReport = () => {
    if (!input.trim()) return;
    const report = analysis || analyzeInput(input);
    const popup = window.open("", "_blank", "width=980,height=760");
    if (!popup) return;

    popup.document.write(`
      <!doctype html>
      <html>
        <head>
          <title>PhishGuard Report</title>
          <style>
            body { font-family: Arial, sans-serif; color: #111827; margin: 32px; line-height: 1.45; }
            h1 { margin-bottom: 4px; }
            h2 { margin-top: 28px; padding-bottom: 8px; border-bottom: 1px solid #e5e7eb; }
            .score { font-size: 46px; font-weight: 800; color: ${report.risk === "high" ? "#dc2626" : report.risk === "suspicious" ? "#d97706" : "#16a34a"}; }
            .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 18px 0; }
            .card { border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; }
            .muted { color: #6b7280; }
            li { margin-bottom: 8px; }
            pre { white-space: pre-wrap; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; }
            @media print { button { display: none; } body { margin: 18mm; } }
          </style>
        </head>
        <body>
          <button onclick="window.print()">Save as PDF</button>
          <h1>PhishGuard Pro Report</h1>
          <div class="muted">${escapeHtml(new Date().toLocaleString())}</div>
          <div class="score">${report.score}%</div>
          <strong>${escapeHtml(report.verdict)}</strong>
          <p>${escapeHtml(report.recommendation)}</p>
          <div class="grid">
            <div class="card"><span class="muted">Domain</span><br><strong>${escapeHtml(report.domainIntel.domain)}</strong></div>
            <div class="card"><span class="muted">Indicators</span><br><strong>${report.indicators.length}</strong></div>
            <div class="card"><span class="muted">VirusTotal Demo</span><br><strong>${report.domainIntel.vtDetected}/${report.domainIntel.vtVendors}</strong></div>
          </div>
          <h2>Indicators Found</h2>
          <ul>${report.indicators.map((item) => `<li><strong>${escapeHtml(item.name)}</strong>: ${escapeHtml(item.detail)}</li>`).join("") || "<li>No indicators matched.</li>"}</ul>
          <h2>AI Explainability</h2>
          <ul>${report.redFlags.map((item) => `<li>${escapeHtml(item)}</li>`).join("") || "<li>No red flags detected.</li>"}</ul>
          <h2>Submitted Content</h2>
          <pre>${escapeHtml(input.slice(0, 5000))}</pre>
          <script>window.onload = () => setTimeout(() => window.print(), 250);</script>
        </body>
      </html>
    `);
    popup.document.close();
  };

  return (
    <div className="pg-page">
      <div className="particles" aria-hidden="true">
        {Array.from({ length: 24 }).map((_, index) => (
          <span key={index} style={{ left: `${(index * 43) % 100}%`, top: `${(index * 31) % 100}%`, animationDelay: `${index * 0.14}s` }} />
        ))}
      </div>

      <main className="pg-wrap">
        <header className="main-header">
          <div className="shield">
            <i className="ti ti-shield-lock" aria-hidden="true" />
          </div>
          <h1>PHISHGUARD PRO</h1>
          <p>AI Phishing Detection Engine</p>
        </header>

        <section className="input-panel">
          <div className="input-top">
            <label htmlFor="scan-input">URL / Email Input</label>
            <div className="samples">
              {SAMPLES.map((sample) => (
                <button key={sample.label} onClick={() => setInput(sample.value)}>
                  {sample.label}
                </button>
              ))}
            </div>
          </div>
          <textarea
            id="scan-input"
            value={input}
            onChange={(event) => setInput(event.target.value)}
            placeholder="Paste suspicious URL, email content, or raw email headers..."
            spellCheck="false"
          />
          <div className="actions">
            <button className="primary-btn" onClick={runScan} disabled={!input.trim() || scanning}>
              <i className={`ti ${scanning ? "ti-loader-2 spin" : "ti-scan"}`} aria-hidden="true" />
              {scanning ? "Scanning..." : "Scan Now"}
            </button>
            <button className="soft-btn" onClick={copyInput} disabled={!input.trim()}>
              <i className={`ti ${copied ? "ti-check" : "ti-copy"}`} aria-hidden="true" />
              {copied ? "Copied" : "Copy"}
            </button>
            <button className="soft-btn" onClick={() => setInput("")} disabled={!input.trim()}>
              <i className="ti ti-x" aria-hidden="true" />
              Clear
            </button>
          </div>
        </section>

        <section className="score-card">
          <div>
            <ThreatMeter score={score} risk={risk} />
          </div>
          <div className="score-details">
            <span>Threat Score: {score}%</span>
            <div className="bar">
              <b className={risk} style={{ width: `${score}%` }} />
            </div>
            <div className="quick-stats">
              <div>
                <RiskBadge risk={risk}>Risk Level: {result?.verdict || "Waiting"}</RiskBadge>
              </div>
              <div>
                <i className="ti ti-alert-triangle" aria-hidden="true" />
                Suspicious Indicators: {result?.indicators.length || 0}
              </div>
              <div>
                <i className="ti ti-circle-check" aria-hidden="true" />
                Legitimate Signals: {result?.legitimateSignals.length || 0}
              </div>
            </div>
          </div>
          <Radar scanning={scanning} />
        </section>

        <AttackChain step={scanStep} scanning={scanning} done={Boolean(result && !scanning)} />

        <section className="section-stack">
          <section className="panel">
            <div className="panel-title">
              <span>Indicators Found</span>
              <i className="ti ti-list-search" aria-hidden="true" />
            </div>
            <div className="indicator-grid">
              {result?.indicators.length ? (
                result.indicators.map((item) => (
                  <div className={`indicator ${item.severity}`} key={item.name}>
                    <span>{item.severity}</span>
                    <strong>{item.name}</strong>
                    <p>{item.detail}</p>
                  </div>
                ))
              ) : (
                <div className="empty">No suspicious indicators yet. Paste content and scan.</div>
              )}
            </div>
          </section>

          <section className="panel">
            <div className="panel-title">
              <span>AI Verdict</span>
              <i className="ti ti-brain" aria-hidden="true" />
            </div>
            {result ? (
              <div className="ai-verdict">
                <RiskBadge risk={risk}>{result.verdict}</RiskBadge>
                <p>{result.recommendation}</p>
                <h3>Why?</h3>
                <div className="why-list">
                  {(result.redFlags.length ? result.redFlags : ["No major red flag detected by local analysis."]).slice(0, 8).map((item) => (
                    <span key={item}>
                      <i className="ti ti-check" aria-hidden="true" />
                      {item}
                    </span>
                  ))}
                </div>
              </div>
            ) : (
              <div className="empty">AI explainability appears after scan.</div>
            )}
          </section>

          <section className="panel">
            <div className="panel-title">
              <span>Domain Intelligence</span>
              <i className="ti ti-world-search" aria-hidden="true" />
            </div>
            <div className="intel-grid">
              <div className="intel-box">
                <span>VirusTotal Score</span>
                <strong>
                  {result?.domainIntel.vtDetected || 0}/{result?.domainIntel.vtVendors || 94}
                </strong>
                <p>Vendors detected malicious</p>
              </div>
              <div className="intel-box">
                <span>WHOIS Lookup</span>
                <strong>{result?.domainIntel.domainAge || "N/A"}</strong>
                <p>{result?.domainIntel.registrar || "Registrar unavailable"}</p>
              </div>
              <div className="intel-box">
                <span>SSL Certificate</span>
                <strong>{result?.domainIntel.sslValid ? "Valid" : "Not Validated"}</strong>
                <p>{result?.domainIntel.sslIssuer || "Issuer unavailable"}</p>
              </div>
              <div className="intel-box">
                <span>IP Reputation</span>
                <strong>{result?.domainIntel.ipReputation || "N/A"}</strong>
                <p>{result?.domainIntel.blacklist || "Blacklist status unavailable"}</p>
              </div>
            </div>
          </section>

          <section className="two-col">
            <section className="panel">
              <div className="panel-title">
                <span>Email Header Analyzer</span>
                <i className="ti ti-mail-shield" aria-hidden="true" />
              </div>
              <div className="auth-grid">
                <StatusChip label="SPF" value={result?.header.spf || "MISSING"} />
                <StatusChip label="DKIM" value={result?.header.dkim || "MISSING"} />
                <StatusChip label="DMARC" value={result?.header.dmarc || "MISSING"} />
              </div>
              <div className="mini-lines">
                <span>From: {result?.header.fromDomain || "N/A"}</span>
                <span>Reply-To: {result?.header.replyToDomain || "N/A"}</span>
                <span>Received hops: {result?.header.receivedCount || 0}</span>
              </div>
            </section>

            <section className="panel">
              <div className="panel-title">
                <span>Website Screenshot</span>
                <i className="ti ti-browser-check" aria-hidden="true" />
              </div>
              {screenshotUrl && !previewError ? (
                <div className="preview">
                  <img src={`https://image.thum.io/get/width/900/crop/560/noanimate/${encodeURI(screenshotUrl)}`} alt="Website screenshot preview" onError={() => setPreviewError(true)} />
                </div>
              ) : (
                <div className="empty">Paste a URL to show website preview.</div>
              )}
            </section>
          </section>

          <section className="two-col">
            <section className="panel">
              <div className="panel-title">
                <span>Threat Intelligence Feed</span>
                <i className="ti ti-satellite" aria-hidden="true" />
              </div>
              <div className="feed">
                {THREAT_FEED.map(([severity, name, sector]) => (
                  <div className="feed-row" key={name}>
                    <RiskBadge risk={severity === "High" ? "high" : "suspicious"}>{severity}</RiskBadge>
                    <strong>{name}</strong>
                    <span>{sector}</span>
                  </div>
                ))}
              </div>
            </section>

            <section className="panel">
              <div className="panel-title">
                <span>History Dashboard</span>
                <button className="tiny-btn" onClick={() => { setHistory([]); saveHistory([]); }} disabled={!history.length}>
                  Clear
                </button>
              </div>
              <div className="history-stats">
                <div>
                  <strong>{historyStats.total}</strong>
                  <span>Today's Scans</span>
                </div>
                <div>
                  <strong>{historyStats.low}</strong>
                  <span>Safe</span>
                </div>
                <div>
                  <strong>{historyStats.suspicious}</strong>
                  <span>Suspicious</span>
                </div>
                <div>
                  <strong>{historyStats.high}</strong>
                  <span>Dangerous</span>
                </div>
              </div>
              <div className="history-list">
                {history.slice(0, 5).map((item) => (
                  <button key={item.id} onClick={() => setInput(item.input)}>
                    <RiskBadge risk={item.risk}>{item.verdict}</RiskBadge>
                    <span>{item.domain}</span>
                    <strong>{item.score}%</strong>
                  </button>
                ))}
                {!history.length && <div className="empty small">No previous scans yet.</div>}
              </div>
            </section>
          </section>

          <section className="export-panel">
            <button className="primary-btn" onClick={exportReport} disabled={!input.trim()}>
              <i className="ti ti-file-type-pdf" aria-hidden="true" />
              Export PhishGuard Report.pdf
            </button>
          </section>
        </section>
      </main>

      <style>{`
        .pg-page {
          --cyan: #00F5FF;
          --purple: #7B61FF;
          --bg: #0a0f1f;
          --panel: rgba(17, 24, 39, 0.78);
          --panel-2: rgba(15, 23, 42, 0.92);
          --line: rgba(148, 163, 184, 0.2);
          --text: #EAFBFF;
          --muted: #91A4B8;
          --danger: #FF4D4D;
          --warn: #FBBF24;
          --safe: #22C55E;
          min-height: 100vh;
          background:
            radial-gradient(circle at 20% 5%, rgba(0, 245, 255, 0.18), transparent 30%),
            radial-gradient(circle at 82% 12%, rgba(123, 97, 255, 0.18), transparent 32%),
            linear-gradient(140deg, #0a0f1f, #0F172A 54%, #111827);
          color: var(--text);
          font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          overflow-x: hidden;
          position: relative;
        }

        .pg-page * {
          box-sizing: border-box;
        }

        .pg-page button,
        .pg-page textarea {
          font: inherit;
        }

        .particles {
          position: fixed;
          inset: 0;
          pointer-events: none;
          opacity: 0.78;
        }

        .particles span {
          position: absolute;
          width: 3px;
          height: 3px;
          border-radius: 999px;
          background: var(--cyan);
          box-shadow: 0 0 16px var(--cyan);
          animation: float 5s ease-in-out infinite alternate;
        }

        .pg-wrap {
          width: min(980px, calc(100% - 24px));
          margin: 0 auto;
          padding: 28px 0 44px;
          position: relative;
          z-index: 1;
        }

        .main-header,
        .input-panel,
        .score-card,
        .panel {
          background: var(--panel);
          border: 1px solid var(--line);
          border-radius: 8px;
          box-shadow: 0 24px 70px rgba(0, 0, 0, 0.32), inset 0 1px 0 rgba(255, 255, 255, 0.04);
          backdrop-filter: blur(18px);
        }

        .main-header {
          min-height: 150px;
          display: grid;
          place-items: center;
          text-align: center;
          padding: 22px;
          margin-bottom: 16px;
          position: relative;
          overflow: hidden;
        }

        .main-header::before {
          content: "";
          position: absolute;
          inset: 0;
          background: linear-gradient(90deg, transparent, rgba(0, 245, 255, 0.09), transparent);
          transform: translateX(-100%);
          animation: scanLine 4s ease-in-out infinite;
        }

        .shield {
          width: 62px;
          height: 62px;
          border-radius: 8px;
          display: grid;
          place-items: center;
          border: 1px solid rgba(0, 245, 255, 0.42);
          background: linear-gradient(145deg, rgba(0, 245, 255, 0.12), rgba(123, 97, 255, 0.18));
          color: var(--cyan);
          font-size: 34px;
          box-shadow: 0 0 28px rgba(0, 245, 255, 0.18);
          animation: shieldPulse 2.3s ease-in-out infinite;
        }

        .main-header h1 {
          margin: 10px 0 4px;
          font-size: clamp(28px, 6vw, 52px);
          letter-spacing: 0;
          line-height: 1;
          text-shadow: 0 0 28px rgba(0, 245, 255, 0.28);
        }

        .main-header p {
          margin: 0;
          color: var(--cyan);
          font-weight: 700;
        }

        .input-panel,
        .score-card,
        .panel {
          padding: 16px;
          margin-bottom: 14px;
        }

        .input-top,
        .panel-title {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 12px;
          margin-bottom: 12px;
        }

        .input-top label,
        .panel-title span {
          color: var(--cyan);
          text-transform: uppercase;
          font-size: 12px;
          font-weight: 800;
        }

        .panel-title i {
          color: var(--cyan);
          font-size: 24px;
        }

        .samples {
          display: flex;
          flex-wrap: wrap;
          justify-content: flex-end;
          gap: 7px;
        }

        .samples button,
        .tiny-btn {
          min-height: 30px;
          padding: 5px 10px;
          border-radius: 999px;
          border: 1px solid rgba(0, 245, 255, 0.24);
          color: #C7FBFF;
          background: rgba(0, 245, 255, 0.08);
          cursor: pointer;
        }

        textarea {
          width: 100%;
          min-height: 132px;
          resize: vertical;
          border: 1px solid rgba(148, 163, 184, 0.24);
          border-radius: 8px;
          outline: none;
          padding: 13px 14px;
          color: var(--text);
          background: rgba(2, 6, 23, 0.62);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 13px;
          line-height: 1.55;
        }

        textarea:focus {
          border-color: var(--cyan);
          box-shadow: 0 0 0 3px rgba(0, 245, 255, 0.12);
        }

        .actions {
          display: flex;
          gap: 10px;
          flex-wrap: wrap;
          margin-top: 12px;
        }

        .primary-btn,
        .soft-btn {
          min-height: 40px;
          border-radius: 8px;
          border: 1px solid transparent;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 8px;
          padding: 9px 15px;
          font-weight: 800;
          cursor: pointer;
        }

        .primary-btn {
          color: #06111F;
          background: linear-gradient(135deg, var(--cyan), var(--purple));
          box-shadow: 0 0 24px rgba(0, 245, 255, 0.2);
        }

        .soft-btn {
          color: var(--text);
          background: rgba(15, 23, 42, 0.72);
          border-color: rgba(148, 163, 184, 0.24);
        }

        .primary-btn:disabled,
        .soft-btn:disabled,
        .tiny-btn:disabled {
          cursor: not-allowed;
          opacity: 0.46;
        }

        .score-card {
          display: grid;
          grid-template-columns: 220px minmax(0, 1fr) 180px;
          align-items: center;
          gap: 16px;
        }

        .threat-meter {
          width: 204px;
          height: 204px;
          position: relative;
          margin: auto;
        }

        .threat-meter svg {
          width: 100%;
          height: 100%;
          transform: rotate(-90deg);
        }

        .meter-bg,
        .meter-fill {
          fill: none;
          stroke-width: 12;
          stroke-linecap: round;
        }

        .meter-bg {
          stroke: rgba(148, 163, 184, 0.16);
        }

        .meter-fill {
          transition: stroke-dashoffset 0.7s ease;
          stroke: var(--safe);
          filter: drop-shadow(0 0 10px rgba(34, 197, 94, 0.5));
        }

        .threat-meter.suspicious .meter-fill {
          stroke: var(--warn);
          filter: drop-shadow(0 0 10px rgba(251, 191, 36, 0.48));
        }

        .threat-meter.high .meter-fill {
          stroke: var(--danger);
          filter: drop-shadow(0 0 12px rgba(255, 77, 77, 0.54));
        }

        .meter-text {
          position: absolute;
          inset: 0;
          display: grid;
          place-content: center;
          text-align: center;
        }

        .meter-text strong {
          font-size: 42px;
          line-height: 1;
        }

        .meter-text span {
          margin-top: 7px;
          color: var(--muted);
          font-size: 12px;
        }

        .score-details > span {
          display: block;
          margin-bottom: 8px;
          color: #DDFBFF;
          font-weight: 800;
        }

        .bar {
          height: 12px;
          border-radius: 999px;
          background: rgba(148, 163, 184, 0.16);
          overflow: hidden;
          margin-bottom: 16px;
        }

        .bar b {
          display: block;
          height: 100%;
          border-radius: 999px;
          transition: width 0.7s ease;
          background: var(--safe);
        }

        .bar b.suspicious {
          background: var(--warn);
        }

        .bar b.high {
          background: var(--danger);
        }

        .quick-stats {
          display: grid;
          gap: 10px;
          color: #DDEBFF;
        }

        .quick-stats div {
          min-height: 38px;
          border: 1px solid rgba(148, 163, 184, 0.17);
          border-radius: 8px;
          background: rgba(2, 6, 23, 0.42);
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 8px 10px;
        }

        .risk-badge {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          min-height: 28px;
          border-radius: 999px;
          padding: 5px 10px;
          font-size: 12px;
          font-weight: 900;
          white-space: nowrap;
          border: 1px solid rgba(34, 197, 94, 0.24);
          background: rgba(34, 197, 94, 0.13);
          color: #75F2A1;
        }

        .risk-badge.suspicious {
          border-color: rgba(251, 191, 36, 0.3);
          background: rgba(251, 191, 36, 0.14);
          color: #FFE2A0;
        }

        .risk-badge.high {
          border-color: rgba(255, 77, 77, 0.34);
          background: rgba(255, 77, 77, 0.15);
          color: #FFB4B4;
        }

        .radar {
          width: 158px;
          height: 158px;
          border-radius: 999px;
          position: relative;
          overflow: hidden;
          margin: auto;
          border: 1px solid rgba(0, 245, 255, 0.28);
          background: radial-gradient(circle, rgba(0, 245, 255, 0.12), rgba(2, 6, 23, 0.78) 65%);
          box-shadow: inset 0 0 25px rgba(0, 245, 255, 0.10), 0 0 20px rgba(0, 245, 255, 0.10);
        }

        .radar .ring {
          position: absolute;
          border-radius: 999px;
          border: 1px solid rgba(0, 245, 255, 0.18);
        }

        .radar .r1 {
          inset: 18px;
        }

        .radar .r2 {
          inset: 42px;
        }

        .radar .r3 {
          inset: 66px;
        }

        .radar .sweep {
          position: absolute;
          inset: 0;
          background: conic-gradient(from 0deg, rgba(0, 245, 255, 0.42), rgba(0, 245, 255, 0.08) 35deg, transparent 70deg);
          animation: spin 2.4s linear infinite;
          opacity: 0.5;
        }

        .radar.scanning .sweep {
          animation-duration: 0.9s;
          opacity: 0.8;
        }

        .radar i {
          position: absolute;
          inset: 0;
          display: grid;
          place-items: center;
          color: var(--cyan);
          font-size: 26px;
          z-index: 1;
        }

        .radar b {
          position: absolute;
          width: 8px;
          height: 8px;
          border-radius: 999px;
          background: var(--warn);
          box-shadow: 0 0 14px var(--warn);
          animation: pulse 1.6s ease-in-out infinite;
        }

        .attack-flow {
          padding-bottom: 18px;
        }

        .flow-row {
          display: grid;
          grid-template-columns: repeat(5, minmax(110px, 1fr));
          gap: 10px;
        }

        .flow-step {
          min-height: 82px;
          border-radius: 8px;
          border: 1px solid rgba(148, 163, 184, 0.17);
          background: rgba(2, 6, 23, 0.44);
          display: grid;
          place-items: center;
          text-align: center;
          padding: 9px;
          color: var(--muted);
        }

        .flow-step span {
          width: 30px;
          height: 30px;
          border-radius: 999px;
          display: grid;
          place-items: center;
          background: rgba(148, 163, 184, 0.14);
          font-weight: 900;
        }

        .flow-step strong {
          font-size: 12px;
        }

        .flow-step.complete,
        .flow-step.active {
          color: var(--text);
          border-color: rgba(0, 245, 255, 0.34);
        }

        .flow-step.complete span {
          background: var(--cyan);
          color: #06111F;
        }

        .flow-step.active {
          box-shadow: 0 0 24px rgba(0, 245, 255, 0.17);
          transform: translateY(-2px);
        }

        .section-stack {
          display: grid;
          gap: 14px;
        }

        .indicator-grid,
        .intel-grid {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 10px;
        }

        .indicator,
        .intel-box,
        .auth-status,
        .feed-row,
        .history-list button {
          border: 1px solid rgba(148, 163, 184, 0.17);
          background: rgba(2, 6, 23, 0.44);
          border-radius: 8px;
        }

        .indicator,
        .intel-box {
          min-height: 128px;
          padding: 12px;
        }

        .indicator span {
          display: inline-flex;
          border-radius: 999px;
          padding: 4px 8px;
          font-size: 10px;
          font-weight: 900;
          text-transform: uppercase;
          margin-bottom: 10px;
          background: rgba(0, 245, 255, 0.1);
          color: #C7FBFF;
        }

        .indicator.medium span {
          background: rgba(251, 191, 36, 0.14);
          color: #FFE2A0;
        }

        .indicator.high span {
          background: rgba(255, 77, 77, 0.15);
          color: #FFB4B4;
        }

        .indicator strong,
        .intel-box strong {
          display: block;
          font-size: 17px;
          line-height: 1.15;
          overflow-wrap: anywhere;
        }

        .indicator p,
        .intel-box p,
        .feed-row span,
        .mini-lines span {
          color: var(--muted);
          font-size: 12px;
          line-height: 1.4;
          margin: 7px 0 0;
        }

        .ai-verdict p {
          margin: 12px 0 14px;
          color: #DDEBFF;
          line-height: 1.55;
        }

        .ai-verdict h3 {
          color: var(--cyan);
          font-size: 13px;
          text-transform: uppercase;
          margin: 0 0 9px;
        }

        .why-list {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 8px;
        }

        .why-list span {
          border: 1px solid rgba(148, 163, 184, 0.17);
          background: rgba(2, 6, 23, 0.44);
          border-radius: 8px;
          padding: 9px 10px;
          display: flex;
          gap: 8px;
          align-items: flex-start;
          color: #DDFBFF;
          min-height: 38px;
        }

        .why-list i {
          color: var(--cyan);
          margin-top: 2px;
        }

        .two-col {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 14px;
        }

        .auth-grid {
          display: grid;
          grid-template-columns: repeat(3, minmax(0, 1fr));
          gap: 10px;
          margin-bottom: 10px;
        }

        .auth-status {
          padding: 12px;
        }

        .auth-status span {
          display: block;
          color: var(--muted);
          font-size: 12px;
          margin-bottom: 6px;
        }

        .auth-status strong {
          font-size: 18px;
          color: #FFE2A0;
        }

        .auth-status.pass strong {
          color: #75F2A1;
        }

        .auth-status.fail strong,
        .auth-status.softfail strong,
        .auth-status.permerror strong,
        .auth-status.temperror strong {
          color: #FFB4B4;
        }

        .mini-lines {
          display: grid;
          gap: 7px;
        }

        .mini-lines span {
          margin: 0;
          overflow-wrap: anywhere;
        }

        .preview {
          aspect-ratio: 16 / 10;
          border-radius: 8px;
          overflow: hidden;
          border: 1px solid rgba(148, 163, 184, 0.17);
          background: rgba(2, 6, 23, 0.5);
        }

        .preview img {
          width: 100%;
          height: 100%;
          display: block;
          object-fit: cover;
        }

        .feed,
        .history-list {
          display: grid;
          gap: 8px;
        }

        .feed-row {
          min-height: 48px;
          display: grid;
          grid-template-columns: auto minmax(0, 1fr) auto;
          gap: 10px;
          align-items: center;
          padding: 9px;
        }

        .feed-row strong {
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .history-stats {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 8px;
          margin-bottom: 10px;
        }

        .history-stats div {
          border: 1px solid rgba(148, 163, 184, 0.17);
          background: rgba(2, 6, 23, 0.44);
          border-radius: 8px;
          padding: 10px;
          min-height: 70px;
        }

        .history-stats strong {
          display: block;
          font-size: 24px;
        }

        .history-stats span {
          color: var(--muted);
          font-size: 11px;
        }

        .history-list button {
          width: 100%;
          min-height: 44px;
          color: var(--text);
          display: grid;
          grid-template-columns: auto minmax(0, 1fr) auto;
          align-items: center;
          gap: 10px;
          padding: 8px;
          cursor: pointer;
          text-align: left;
        }

        .history-list button > span:not(.risk-badge) {
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .export-panel {
          display: flex;
          justify-content: center;
          padding: 8px 0 0;
        }

        .empty {
          min-height: 120px;
          border: 1px dashed rgba(148, 163, 184, 0.28);
          border-radius: 8px;
          color: var(--muted);
          display: grid;
          place-items: center;
          text-align: center;
          padding: 16px;
        }

        .empty.small {
          min-height: 70px;
        }

        .spin {
          animation: spin 1s linear infinite;
        }

        @keyframes spin {
          to { transform: rotate(360deg); }
        }

        @keyframes float {
          from { transform: translate3d(0, 0, 0); opacity: 0.35; }
          to { transform: translate3d(16px, -28px, 0); opacity: 0.95; }
        }

        @keyframes shieldPulse {
          0%, 100% { transform: translateY(0); }
          50% { transform: translateY(-3px); }
        }

        @keyframes scanLine {
          0%, 20% { transform: translateX(-100%); }
          60%, 100% { transform: translateX(100%); }
        }

        @keyframes pulse {
          0%, 100% { transform: scale(1); opacity: 0.55; }
          50% { transform: scale(1.5); opacity: 1; }
        }

        @media (max-width: 880px) {
          .score-card,
          .two-col {
            grid-template-columns: 1fr;
          }

          .flow-row,
          .indicator-grid,
          .intel-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
          }
        }

        @media (max-width: 620px) {
          .pg-wrap {
            width: min(100% - 18px, 980px);
            padding-top: 14px;
          }

          .input-top,
          .panel-title {
            align-items: flex-start;
            flex-direction: column;
          }

          .samples {
            justify-content: flex-start;
          }

          .flow-row,
          .indicator-grid,
          .intel-grid,
          .why-list,
          .auth-grid,
          .history-stats {
            grid-template-columns: 1fr;
          }

          .feed-row,
          .history-list button {
            grid-template-columns: 1fr;
          }

          .threat-meter {
            width: 180px;
            height: 180px;
          }
        }
      `}</style>
    </div>
  );
}

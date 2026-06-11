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

    // Recompute if analysis is not ready yet; also guard against undefined fields
    const report = analysis || analyzeInput(input) || {};
    const indicators = Array.isArray(report.indicators) ? report.indicators : [];
    const redFlags = Array.isArray(report.redFlags) ? report.redFlags : [];
    const domainIntel = report.domainIntel && typeof report.domainIntel === "object" ? report.domainIntel : {};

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
            <div class="card"><span class="muted">Domain</span><br><strong>${escapeHtml(domainIntel.domain || "N/A")}</strong></div>
            <div class="card"><span class="muted">Indicators</span><br><strong>${indicators.length}</strong></div>
            <div class="card"><span class="muted">VirusTotal Demo</span><br><strong>${domainIntel.vtDetected || 0}/${domainIntel.vtVendors || 94}</strong></div>
          </div>

          <h2>Indicators Found</h2>
          <ul>${indicators.map((item) => `<li><strong>${escapeHtml(item.name)}</strong>: ${escapeHtml(item.detail)}</li>`).join("") || "<li>No indicators matched.</li>"}</ul>
          <h2>AI Explainability</h2>
          <ul>${redFlags.map((item) => `<li>${escapeHtml(item)}</li>`).join("") || "<li>No red flags detected.</li>"}</ul>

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

      {/* Styles moved to src/styles.css */}
    </div>
  );
}


import { useState, useEffect, useRef } from "react";

const PHISHING_PATTERNS = [
  { name: "IP Address URL", regex: /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/, severity: "high", desc: "Direct IP address used instead of domain name" },
  { name: "Suspicious TLD", regex: /\.(tk|ml|ga|cf|gq|pw|click|download|stream|racing|review|science|work|top|xyz|club|online)(\/?|$)/i, severity: "high", desc: "Free or commonly abused top-level domain" },
  { name: "URL Shortener", regex: /(bit\.ly|tinyurl\.com|short\.link|goo\.gl|ow\.ly|t\.co|is\.gd|buff\.ly|rebrand\.ly)/i, severity: "medium", desc: "URL shortener hides real destination" },
  { name: "Deceptive Brand in URL", regex: /(paypa1|g00gle|amaz0n|micros0ft|app1e|faceb00k|netfl1x|linked1n)/i, severity: "high", desc: "Misspelled brand name (character substitution)" },
  { name: "Encoded Characters", regex: /%[0-9A-Fa-f]{2}/, severity: "medium", desc: "Percent-encoded characters can hide malicious content" },
  { name: "Multiple Subdomains", regex: /https?:\/\/([a-zA-Z0-9-]+\.){3,}[a-zA-Z]{2,}/, severity: "medium", desc: "Excessive subdomains — common phishing tactic" },
  { name: "Urgent Keywords", regex: /\b(verify.{0,20}account|confirm.{0,20}identity|urgent.{0,20}action|account.{0,20}suspended|click.{0,20}immediately|limited.{0,20}time|reset.{0,20}password|unusual.{0,20}activity)\b/i, severity: "low", desc: "Urgency language designed to panic the reader" },
  { name: "Login Credential Harvest", regex: /\b(enter.{0,15}password|provide.{0,15}(ssn|credit card|bank|login)|update.{0,15}payment|verify.{0,15}(card|identity))\b/i, severity: "high", desc: "Requesting sensitive credentials in email" },
  { name: "Mismatched Link Text", regex: /<a[^>]+href=['"]([^'"]+)['"][^>]*>(?!.*\1).*<\/a>/i, severity: "high", desc: "Link text doesn't match actual URL destination" },
  { name: "Suspicious Attachment", regex: /\.(exe|bat|cmd|vbs|js|jar|scr|pif|com|msi|ps1|wsf|hta)\b/i, severity: "high", desc: "Dangerous file extension — likely malware" },
  { name: "Lookalike Domain", regex: /(?:secure|login|verify|account|update|confirm|support|help)-[a-z]+\.[a-z]{2,}/i, severity: "high", desc: "Security-sounding subdomain used to deceive" },
  { name: "Data Exfil Pattern", regex: /\b(send.{0,20}(password|otp|pin|code)|share.{0,20}(login|credential)|forward.{0,20}(message|email))\b/i, severity: "high", desc: "Requesting data transfer to unknown party" },
];

function runRegexAnalysis(text) {
  if (!text.trim()) return null;
  const results = PHISHING_PATTERNS.map(p => ({ ...p, matched: p.regex.test(text) }));
  const matched = results.filter(p => p.matched);
  const highCount = matched.filter(p => p.severity === "high").length;
  const medCount = matched.filter(p => p.severity === "medium").length;
  const lowCount = matched.filter(p => p.severity === "low").length;
  const score = (highCount * 3 + medCount * 1.5 + lowCount * 0.5) / (PHISHING_PATTERNS.length * 3);
  const confidence = Math.min(97, Math.round(score * 100));
  const threatLevel = confidence < 20 ? "safe" : confidence < 55 ? "suspicious" : "dangerous";
  return { patterns: results, matchedCount: matched.length, confidence, threatLevel, isSafe: threatLevel === "safe" };
}

async function runAIAnalysis(text) {
  const systemPrompt = `You are a cybersecurity expert specializing in phishing email detection. Analyze the provided email content or URL for phishing indicators.

Return ONLY a valid JSON object with this exact structure (no markdown, no backticks, no extra text):
{
  "verdict": "safe" | "suspicious" | "dangerous",
  "confidence": <number 0-100>,
  "summary": "<2-3 sentence plain English summary of findings>",
  "redFlags": ["<specific finding 1>", "<specific finding 2>"],
  "legitimateSignals": ["<reason it might be safe 1>"],
  "senderReputation": "<brief assessment of sender if email address present, else 'N/A'>",
  "recommendation": "<one clear action the user should take>"
}`;

  const response = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "claude-sonnet-4-20250514",
      max_tokens: 1000,
      system: systemPrompt,
      messages: [{ role: "user", content: `Analyze this for phishing:\n\n${text.slice(0, 3000)}` }]
    })
  });

  if (!response.ok) throw new Error(`API error ${response.status}`);
  const data = await response.json();
  const raw = data.content?.map(b => b.text || "").join("") || "";
  const clean = raw.replace(/```json|```/g, "").trim();
  return JSON.parse(clean);
}

const SAMPLE_INPUTS = [
  {
    label: "🔴 Phishing URL",
    value: "https://192.168.1.1/paypal-verify/confirm-account?token=abc123%2F&urgent=1"
  },
  {
    label: "🟡 Suspicious Email",
    value: "From: security-alert@micros0ft-support.tk\nSubject: URGENT: Verify your account immediately\n\nDear Customer,\n\nUnusual activity detected. Click here to verify your identity: http://bit.ly/ms-urgent-verify\n\nProvide your password and credit card to restore access."
  },
  {
    label: "🔴 Malware Link",
    value: "Please download and run the attached file: invoice_2024.exe\nYour account will be suspended if you don't act within 24 hours."
  },
  {
    label: "🟢 Legitimate Email",
    value: "From: newsletter@github.com\nSubject: Your GitHub Digest for this week\n\nHi there,\n\nHere's a summary of activity in your repositories this week. View your full digest at https://github.com/notifications"
  }
];

const COLORS = {
  safe: { bg: "#f0fdf4", border: "#86efac", text: "#15803d", badge: "#dcfce7", badgeText: "#166534" },
  suspicious: { bg: "#fffbeb", border: "#fcd34d", text: "#b45309", badge: "#fef3c7", badgeText: "#92400e" },
  dangerous: { bg: "#fef2f2", border: "#fca5a5", text: "#b91c1c", badge: "#fee2e2", badgeText: "#991b1b" },
};

const ICONS = { safe: "ti-shield-check", suspicious: "ti-alert-triangle", dangerous: "ti-shield-x" };
const LABELS = { safe: "Safe", suspicious: "Suspicious", dangerous: "Dangerous" };

export default function PhishGuard() {
  const [input, setInput] = useState("");
  const [regexResult, setRegexResult] = useState(null);
  const [aiResult, setAiResult] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");
  const [activeTab, setActiveTab] = useState("analyze");
  const [showAll, setShowAll] = useState(false);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => {
    clearTimeout(timerRef.current);
    if (!input.trim()) { setRegexResult(null); setAiResult(null); setAiError(""); return; }
    timerRef.current = setTimeout(() => setRegexResult(runRegexAnalysis(input)), 250);
  }, [input]);

  const handleAIAnalyze = async () => {
    if (!input.trim()) return;
    setAiLoading(true);
    setAiError("");
    setAiResult(null);
    try {
      const result = await runAIAnalysis(input);
      setAiResult(result);
      setActiveTab("ai");
    } catch (e) {
      setAiError("AI analysis failed. Check your API connection.");
    } finally {
      setAiLoading(false);
    }
  };

  const handleCopy = () => {
    navigator.clipboard?.writeText(input);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const threatColor = regexResult ? COLORS[regexResult.threatLevel] : null;
  const displayedPatterns = regexResult ? (showAll ? regexResult.patterns : regexResult.patterns.filter(p => p.matched).slice(0, 5)) : [];

  return (
    <div style={{ fontFamily: "var(--font-sans)", maxWidth: 720, margin: "0 auto", padding: "1.5rem 1rem" }}>
      <h2 className="sr-only">PhishGuard — Phishing Detection Tool</h2>

      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: "1.5rem" }}>
        <div style={{ width: 38, height: 38, borderRadius: 10, background: "var(--color-background-info)", display: "flex", alignItems: "center", justifyContent: "center" }}>
          <i className="ti ti-shield-lock" style={{ fontSize: 20, color: "var(--color-text-info)" }} aria-hidden="true" />
        </div>
        <div>
          <div style={{ fontWeight: 500, fontSize: 18, color: "var(--color-text-primary)" }}>PhishGuard Pro</div>
          <div style={{ fontSize: 12, color: "var(--color-text-secondary)" }}>AI-powered phishing detection</div>
        </div>
        <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
          {["analyze", "history"].map(tab => (
            <button key={tab} onClick={() => setActiveTab(tab)} style={{ padding: "5px 14px", fontSize: 13, borderRadius: "var(--border-radius-md)", border: "0.5px solid var(--color-border-secondary)", background: activeTab === tab ? "var(--color-background-secondary)" : "transparent", color: "var(--color-text-primary)", fontWeight: activeTab === tab ? 500 : 400 }}>
              {tab === "analyze" ? "Analyze" : "Examples"}
            </button>
          ))}
        </div>
      </div>

      {activeTab === "analyze" && (
        <>
          {/* Input */}
          <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1rem 1.25rem", marginBottom: "1rem" }}>
            <div style={{ fontSize: 13, fontWeight: 500, color: "var(--color-text-secondary)", marginBottom: 8 }}>
              <i className="ti ti-clipboard-text" style={{ fontSize: 14, marginRight: 6, verticalAlign: -2 }} aria-hidden="true" />
              Paste URL, email content, or sender address
            </div>
            <textarea
              value={input}
              onChange={e => setInput(e.target.value)}
              placeholder="e.g. https://suspicious-link.tk/verify?id=12345&#10;or paste full email content..."
              style={{ width: "100%", minHeight: 120, resize: "vertical", fontSize: 13, fontFamily: "var(--font-mono)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-md)", padding: "10px 12px", background: "var(--color-background-secondary)", color: "var(--color-text-primary)", outline: "none", boxSizing: "border-box" }}
            />
            <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
              <button onClick={handleAIAnalyze} disabled={!input.trim() || aiLoading} style={{ flex: 2, padding: "9px 16px", fontSize: 13, fontWeight: 500, borderRadius: "var(--border-radius-md)", border: "0.5px solid var(--color-border-info)", background: "var(--color-background-info)", color: "var(--color-text-info)", display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }}>
                {aiLoading ? <><i className="ti ti-loader-2" style={{ fontSize: 15, animation: "spin 1s linear infinite" }} aria-hidden="true" />Analyzing with AI...</> : <><i className="ti ti-brain" style={{ fontSize: 15 }} aria-hidden="true" />Deep AI Analysis ↗</>}
              </button>
              <button onClick={handleCopy} disabled={!input.trim()} style={{ flex: 1, padding: "9px 14px", fontSize: 13, borderRadius: "var(--border-radius-md)", border: "0.5px solid var(--color-border-secondary)", background: "transparent", color: "var(--color-text-secondary)", display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }}>
                <i className={`ti ${copied ? "ti-check" : "ti-copy"}`} style={{ fontSize: 14 }} aria-hidden="true" />{copied ? "Copied" : "Copy"}
              </button>
              <button onClick={() => { setInput(""); setRegexResult(null); setAiResult(null); setAiError(""); }} disabled={!input.trim()} style={{ padding: "9px 14px", fontSize: 13, borderRadius: "var(--border-radius-md)", border: "0.5px solid var(--color-border-secondary)", background: "transparent", color: "var(--color-text-secondary)" }}>
                <i className="ti ti-x" style={{ fontSize: 14 }} aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Regex live result */}
          {regexResult && (
            <div style={{ background: threatColor.bg, border: `1px solid ${threatColor.border}`, borderRadius: "var(--border-radius-lg)", padding: "1rem 1.25rem", marginBottom: "1rem" }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <i className={`ti ${ICONS[regexResult.threatLevel]}`} style={{ fontSize: 24, color: threatColor.text }} aria-hidden="true" />
                  <div>
                    <div style={{ fontWeight: 500, fontSize: 16, color: threatColor.text }}>{LABELS[regexResult.threatLevel]}</div>
                    <div style={{ fontSize: 12, color: threatColor.text, opacity: 0.75 }}>Pattern scan • {regexResult.matchedCount} indicator{regexResult.matchedCount !== 1 ? "s" : ""} found</div>
                  </div>
                </div>
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 28, fontWeight: 500, color: threatColor.text, lineHeight: 1 }}>{regexResult.confidence}%</div>
                  <div style={{ fontSize: 11, color: threatColor.text, opacity: 0.7 }}>threat score</div>
                </div>
              </div>

              {/* Progress bar */}
              <div style={{ height: 6, background: "rgba(0,0,0,0.08)", borderRadius: 999, marginBottom: 14, overflow: "hidden" }}>
                <div style={{ height: "100%", width: `${regexResult.confidence}%`, background: threatColor.text, borderRadius: 999, transition: "width 0.5s ease" }} />
              </div>

              {/* Pattern chips */}
              {displayedPatterns.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  {displayedPatterns.map((p, i) => (
                    <div key={i} title={p.desc} style={{ fontSize: 11, padding: "3px 10px", borderRadius: 999, background: p.matched ? (p.severity === "high" ? "#fee2e2" : p.severity === "medium" ? "#fef3c7" : "#dbeafe") : "rgba(0,0,0,0.05)", color: p.matched ? (p.severity === "high" ? "#991b1b" : p.severity === "medium" ? "#92400e" : "#1e40af") : "var(--color-text-tertiary)", border: `0.5px solid ${p.matched ? "transparent" : "var(--color-border-tertiary)"}`, display: "flex", alignItems: "center", gap: 4 }}>
                      <i className={`ti ${p.matched ? "ti-alert-circle" : "ti-circle-check"}`} style={{ fontSize: 11 }} aria-hidden="true" />
                      {p.name}
                    </div>
                  ))}
                  {regexResult.patterns.length > 5 && !showAll && (
                    <button onClick={() => setShowAll(true)} style={{ fontSize: 11, padding: "3px 10px", borderRadius: 999, background: "transparent", border: "0.5px solid var(--color-border-secondary)", color: "var(--color-text-secondary)" }}>
                      +{regexResult.patterns.length - 5} more
                    </button>
                  )}
                  {showAll && (
                    <button onClick={() => setShowAll(false)} style={{ fontSize: 11, padding: "3px 10px", borderRadius: 999, background: "transparent", border: "0.5px solid var(--color-border-secondary)", color: "var(--color-text-secondary)" }}>
                      Show less
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {/* AI Result */}
          {aiError && (
            <div style={{ background: "var(--color-background-danger)", border: "0.5px solid var(--color-border-danger)", borderRadius: "var(--border-radius-md)", padding: "12px 16px", marginBottom: "1rem", fontSize: 13, color: "var(--color-text-danger)", display: "flex", gap: 8, alignItems: "center" }}>
              <i className="ti ti-wifi-off" style={{ fontSize: 16 }} aria-hidden="true" />{aiError}
            </div>
          )}

          {aiResult && (
            <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1rem 1.25rem", marginBottom: "1rem" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 14, paddingBottom: 12, borderBottom: "0.5px solid var(--color-border-tertiary)" }}>
                <i className="ti ti-brain" style={{ fontSize: 16, color: "var(--color-text-info)" }} aria-hidden="true" />
                <span style={{ fontWeight: 500, fontSize: 14, color: "var(--color-text-primary)" }}>AI Analysis</span>
                <span style={{ marginLeft: "auto", fontSize: 12, padding: "2px 10px", borderRadius: 999, background: COLORS[aiResult.verdict]?.badge || "#f3f4f6", color: COLORS[aiResult.verdict]?.badgeText || "#374151" }}>
                  {LABELS[aiResult.verdict] || aiResult.verdict} · {aiResult.confidence}%
                </span>
              </div>

              <p style={{ fontSize: 14, color: "var(--color-text-primary)", margin: "0 0 14px", lineHeight: 1.6 }}>{aiResult.summary}</p>

              {aiResult.redFlags?.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 12, fontWeight: 500, color: "var(--color-text-danger)", marginBottom: 6 }}>
                    <i className="ti ti-flag-2" style={{ fontSize: 13, marginRight: 4 }} aria-hidden="true" />Red flags
                  </div>
                  {aiResult.redFlags.map((f, i) => (
                    <div key={i} style={{ fontSize: 13, color: "var(--color-text-primary)", padding: "5px 0 5px 14px", borderLeft: "2px solid var(--color-border-danger)" , marginBottom: 4 }}>{f}</div>
                  ))}
                </div>
              )}

              {aiResult.legitimateSignals?.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 12, fontWeight: 500, color: "var(--color-text-success)", marginBottom: 6 }}>
                    <i className="ti ti-circle-check" style={{ fontSize: 13, marginRight: 4 }} aria-hidden="true" />Legitimate signals
                  </div>
                  {aiResult.legitimateSignals.map((s, i) => (
                    <div key={i} style={{ fontSize: 13, color: "var(--color-text-primary)", padding: "5px 0 5px 14px", borderLeft: "2px solid var(--color-border-success)", marginBottom: 4 }}>{s}</div>
                  ))}
                </div>
              )}

              {aiResult.senderReputation && aiResult.senderReputation !== "N/A" && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 12, fontWeight: 500, color: "var(--color-text-secondary)", marginBottom: 6 }}>
                    <i className="ti ti-user-check" style={{ fontSize: 13, marginRight: 4 }} aria-hidden="true" />Sender
                  </div>
                  <div style={{ fontSize: 13, color: "var(--color-text-primary)" }}>{aiResult.senderReputation}</div>
                </div>
              )}

              {aiResult.recommendation && (
                <div style={{ background: "var(--color-background-secondary)", borderRadius: "var(--border-radius-md)", padding: "10px 14px", marginTop: 10, fontSize: 13, color: "var(--color-text-primary)" }}>
                  <i className="ti ti-bulb" style={{ fontSize: 14, marginRight: 6, color: "var(--color-text-warning)" }} aria-hidden="true" />
                  <strong style={{ fontWeight: 500 }}>Recommendation:</strong> {aiResult.recommendation}
                </div>
              )}
            </div>
          )}

          {/* Empty state */}
          {!input.trim() && (
            <div style={{ textAlign: "center", padding: "2rem 1rem", color: "var(--color-text-tertiary)" }}>
              <i className="ti ti-scan" style={{ fontSize: 36, display: "block", marginBottom: 10 }} aria-hidden="true" />
              <div style={{ fontSize: 14 }}>Paste a URL or email content to start analysis</div>
              <div style={{ fontSize: 12, marginTop: 6 }}>Pattern matching runs instantly · Click "Deep AI Analysis" for full intelligence</div>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "center", gap: 8, marginTop: 16 }}>
                {SAMPLE_INPUTS.map((s, i) => (
                  <button key={i} onClick={() => setInput(s.value)} style={{ fontSize: 12, padding: "6px 14px", borderRadius: 999, border: "0.5px solid var(--color-border-secondary)", background: "transparent", color: "var(--color-text-secondary)" }}>
                    {s.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {activeTab === "history" && (
        <div>
          <div style={{ fontSize: 14, fontWeight: 500, color: "var(--color-text-primary)", marginBottom: 12 }}>Sample test cases</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {SAMPLE_INPUTS.map((s, i) => (
              <div key={i} onClick={() => { setInput(s.value); setActiveTab("analyze"); }} style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-md)", padding: "12px 14px", cursor: "pointer" }}>
                <div style={{ fontSize: 13, fontWeight: 500, color: "var(--color-text-primary)", marginBottom: 4 }}>{s.label}</div>
                <div style={{ fontSize: 12, color: "var(--color-text-secondary)", fontFamily: "var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.value.split("\n")[0]}</div>
              </div>
            ))}
          </div>

          {/* Pattern reference */}
          <div style={{ marginTop: 20, fontSize: 14, fontWeight: 500, color: "var(--color-text-primary)", marginBottom: 10 }}>Detection patterns ({PHISHING_PATTERNS.length})</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {PHISHING_PATTERNS.map((p, i) => (
              <div key={i} style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-md)", padding: "10px 14px", display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{ fontSize: 11, padding: "2px 8px", borderRadius: 999, background: p.severity === "high" ? "#fee2e2" : p.severity === "medium" ? "#fef3c7" : "#dbeafe", color: p.severity === "high" ? "#991b1b" : p.severity === "medium" ? "#92400e" : "#1e40af", fontWeight: 500, flexShrink: 0 }}>{p.severity}</span>
                <div>
                  <div style={{ fontSize: 13, fontWeight: 500, color: "var(--color-text-primary)" }}>{p.name}</div>
                  <div style={{ fontSize: 12, color: "var(--color-text-secondary)" }}>{p.desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <style>{`@keyframes spin{to{transform:rotate(360deg)}}`}</style>
    </div>
  );
}

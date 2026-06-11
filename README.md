# PhishGuard Pro

> **AI Phishing Detection Engine** - Advanced email and URL analysis for phishing threat detection

![License](https://img.shields.io/badge/license-MIT-green) ![Version](https://img.shields.io/badge/version-1.0.0-blue)

## Overview

PhishGuard Pro is a sophisticated web-based application that analyzes URLs, emails, and raw email headers to detect phishing threats using pattern matching, domain intelligence, and email authentication verification.

## Features

### 🛡️ Core Detection
- **URL Analysis** - Detects phishing URLs using IP addresses, suspicious domains, and encoded characters
- **Email Header Analysis** - Verifies SPF, DKIM, and DMARC authentication protocols
- **Pattern Recognition** - Matches 12+ phishing indicators including credential requests, suspicious attachments, and urgency language
- **Domain Intelligence** - WHOIS lookup, SSL certificate validation, IP reputation checking
- **Threat Intelligence Feed** - Real-time threat data feed with severity indicators

### 📊 AI-Powered Analysis
- **Threat Scoring** - 0-100% risk assessment with dynamic severity classification
- **Red Flag Detection** - AI explainability showing specific threat signals
- **Legitimate Signal Analysis** - Identifies protective factors (HTTPS, trusted domains, authentication passes)
- **Attack Chain Visualization** - Step-by-step analysis flow with real-time scanning animation

### 📈 User Features
- **Sample Testing** - Pre-loaded phishing examples for quick testing
- **History Dashboard** - Tracks recent scans with risk categorization
- **Export Reports** - Generate PDF reports with full analysis details
- **Website Screenshots** - Preview website content before interaction
- **Real-time Scanning** - Live threat meter with animated radar visualization

## Installation

### Prerequisites
- Node.js 16+ 
- npm or yarn

### Setup
```bash
# Clone the repository
git clone https://github.com/yashsharma7562-lang/PHISHGUARD-PRO.git
cd PHISHGUARD-PRO

# Install dependencies
npm install

# Start development server
npm run dev
```

The application will be available at `http://127.0.0.1:5174/`

## Usage

1. **Paste Content** - Enter a URL, email content, or raw email headers
2. **Select Sample** - Or choose from pre-loaded phishing examples
3. **Scan Now** - Click to analyze with threat detection engine
4. **Review Results** - Check threat score, indicators, and recommendations
5. **Export Report** - Generate PDF for documentation and sharing

## Technical Stack

- **Frontend Framework** - React 19
- **Build Tool** - Vite 7
- **Styling** - CSS with CSS Variables (Dark Theme)
- **Icons** - Tabler Icons
- **Storage** - LocalStorage for scan history

## Project Structure

```
phishguard/
├── index.html                    # HTML entry point
├── package.json                  # Dependencies & scripts
├── PhishGuard-Pro.jsx           # Main React component
├── src/
│   ├── main.jsx                 # React entry point
│   └── styles.css               # Global styles
└── dist/                        # Build output
```

## Detection Patterns

The application detects the following phishing indicators:

| Pattern | Severity | Details |
|---------|----------|---------|
| IP Address URL | HIGH | URLs using raw IP instead of domain |
| Suspicious TLD | HIGH | .tk, .ml, .ga, .cf and other abuse-prone TLDs |
| Brand Spoofing | HIGH | Lookalike spellings (paypa1, g00gle, etc.) |
| Credential Request | HIGH | Requests for passwords, SSN, credit cards, OTP |
| Suspicious Attachment | HIGH | .exe, .bat, .jar, .ps1, .msi and other executables |
| URL Shortener | MEDIUM | bit.ly, tinyurl, goo.gl and other shorteners |
| Encoded Characters | MEDIUM | URL-encoded suspicious content |
| Multiple Subdomains | MEDIUM | Excessive subdomains mimicking legitimate services |
| Long URL | MEDIUM | Obfuscated URLs over 95 characters |
| Urgency Language | LOW | Force-action phrases ("verify immediately", "suspended") |
| Reply-To Mismatch | MEDIUM | From/Reply-To domain mismatches |
| Punycode Domain | HIGH | International domain exploitation (homograph attacks) |

## Scripts

```bash
# Development server with hot reload
npm run dev

# Production build
npm run build

# Preview production build
npm run preview
```

## Email Authentication

The analyzer checks three email authentication protocols:

- **SPF (Sender Policy Framework)** - Authorizes IP addresses to send mail
- **DKIM (DomainKeys Identified Mail)** - Cryptographic signature verification
- **DMARC (Domain-based Message Authentication)** - Policy and reporting

Status indicators: PASS, FAIL, SOFTFAIL, MISSING, and error states.

## Security & Privacy

- **Client-side Analysis** - All processing happens in your browser
- **No Data Transmission** - Input is never sent to external servers
- **Local Storage Only** - Scan history saved locally on your device
- **Regex Pattern Matching** - Rule-based detection, no AI/ML overhead

## Screenshots

### Threat Meter Dashboard
- Real-time threat score visualization
- Risk-level indicator with color coding
- Animated radar scanning display

### Analysis Results
- Pattern matching indicators with severity levels
- Red flag explanation with actionable recommendations
- Domain intelligence with VirusTotal integration

## Disclaimer

PhishGuard Pro is designed as an educational and analytical tool. While it detects common phishing patterns, **no tool can guarantee 100% accuracy**. Always:
- Verify suspicious emails with the official company contact
- Check URLs carefully before clicking
- Enable two-factor authentication on important accounts
- Report phishing attempts to appropriate authorities

## Contributing

Contributions are welcome! Areas for enhancement:
- Additional phishing pattern detection
- Machine learning integration
- Real VirusTotal API integration
- Browser extension version
- Mobile app version

## License

MIT License - See LICENSE file for details

## Author

Created by Yash Sharma (yashsharma7562-lang)

---

**Note:** This is a demo/educational application. For production use, integrate with professional threat intelligence APIs and implement backend analysis for enhanced security.

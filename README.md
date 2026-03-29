\# ARIA — Autonomous Reconnaissance \& Intelligence Agent



> Voice-controlled AI security agent that autonomously investigates domains,

> maps attack surfaces, and delivers spoken threat briefings in real time.



!\[Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square\&logo=python)

!\[Flask](https://img.shields.io/badge/Flask-2.x-black?style=flat-square\&logo=flask)

!\[Claude](https://img.shields.io/badge/Powered%20by-Claude%20AI-orange?style=flat-square)

!\[MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=flat-square)

!\[License](https://img.shields.io/badge/License-MIT-green?style=flat-square)



\---



\## What is ARIA?



ARIA is an autonomous cybersecurity recon agent. You give it a target domain —

it runs 6 security tools in sequence, reasons over the findings using Claude AI,

maps everything to MITRE ATT\&CK, and speaks a threat briefing back to you.



Built as a portfolio project demonstrating agentic AI + cybersecurity engineering.



\---



\## Demo

```

Input:  google.com

Output: 318 subdomains found

&#x20;       CVE-2026-2331 \[CRITICAL/9.8] detected

&#x20;       SSL expiry: Jun 1 2026 (63 days)

&#x20;       MITRE techniques: T1190, T1083, T1071, T1566, T1059

&#x20;       → Spoken threat briefing delivered via TTS

```



\---



\## Architecture

```

User speaks domain

&#x20;      ↓

&#x20; Flask Backend

&#x20;      ↓

&#x20; ReAct Agent (Claude claude-sonnet-4-20250514)

&#x20;      ↓

┌──────────────────────────────────────────┐

│  Tool 1: Subdomain Enumeration (crt.sh)  │

│  Tool 2: Technology Fingerprinting       │

│  Tool 3: SSL / TLS Inspection            │

│  Tool 4: CVE Lookup (NVD API)            │

│  Tool 5: Breach Check (HIBP API)         │

│  Tool 6: MITRE ATT\&CK Mapper (Claude)    │

└──────────────────────────────────────────┘

&#x20;      ↓

&#x20; Final Threat Briefing → TTS Spoken Output

```



\---



\## Features



\- \*\*Voice input\*\* — speak the target domain via microphone

\- \*\*6 autonomous recon tools\*\* — all passive, legal, bug-bounty safe

\- \*\*ReAct agent loop\*\* — Claude reasons step by step over findings

\- \*\*Live UI\*\* — tool cards update in real time via SSE streaming

\- \*\*MITRE ATT\&CK mapping\*\* — techniques mapped with reasoning

\- \*\*Spoken output\*\* — threat briefing read aloud via Windows SAPI5

\- \*\*Report export\*\* — download findings as `.txt` report



\---



\## Tech Stack



| Layer | Technology |

|---|---|

| Agent brain | Anthropic Claude (claude-sonnet-4-20250514) |

| Backend | Python, Flask |

| Recon tools | dnspython, requests, ssl, socket, builtwith |

| CVE data | NVD API (free, no key needed) |

| Breach data | HaveIBeenPwned API |

| Voice input | SpeechRecognition + Google STT |

| Voice output | pyttsx3 (Windows SAPI5) |

| Frontend | HTML/CSS/JS — dark terminal aesthetic |



\---



\## Setup

```bash

\# 1. Clone the repo

git clone https://github.com/karthi108/aria-security-agent.git

cd aria-security-agent



\# 2. Install dependencies

pip install -r requirements.txt



\# 3. Create .env file

echo "ANTHROPIC\_API\_KEY=your\_key\_here" > .env



\# 4. Run

python app.py



\# 5. Open browser

http://localhost:5000

```



> \*\*Windows note:\*\* If `pyaudio` fails, run `pip install pipwin \&\& pipwin install pyaudio`



\---



\## Usage



1\. Type or speak a target domain (e.g. `example.com`)

2\. Click \*\*Investigate\*\* or press \*\*Voice\*\*

3\. Watch all 6 tools run live in the UI

4\. Read the MITRE ATT\&CK table

5\. Click \*\*Read Aloud\*\* to hear the spoken threat briefing

6\. Click \*\*Download Report\*\* to save findings



\---



\## Author



\*\*Karthikeyan Senthilkumar\*\*

MSc Computer Science (Cybersecurity) — EPITA Paris, 2026



\[!\[LinkedIn](https://img.shields.io/badge/LinkedIn-karthikeyan108-blue?style=flat-square\&logo=linkedin)](https://linkedin.com/in/karthikeyan108)

\[!\[Portfolio](https://img.shields.io/badge/Portfolio-karthikeyanpf.netlify.app-teal?style=flat-square)](https://karthikeyanpf.netlify.app)


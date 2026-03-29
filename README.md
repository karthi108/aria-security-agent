



\# ARIA — Autonomous Reconnaissance \& Intelligence Agent



A voice-controlled AI security agent that autonomously investigates domains using 6 recon tools and maps findings to MITRE ATT\&CK.



\## What it does

\- Subdomain enumeration via certificate transparency

\- Technology fingerprinting

\- SSL/TLS inspection

\- CVE lookup via NVD API

\- Breach detection via HaveIBeenPwned

\- MITRE ATT\&CK mapping via Claude AI

\- Spoken threat briefing via TTS



\## Stack

Python, Flask, Anthropic Claude API, SpeechRecognition, pyttsx3



\## Setup

1\. Clone the repo

2\. pip install -r requirements.txt

3\. Create .env with ANTHROPIC\_API\_KEY=your\_key

4\. python app.py

5\. Open http://localhost:5000



\## Demo

Investigate any domain — ARIA runs all 6 tools autonomously and delivers a spoken threat briefing.


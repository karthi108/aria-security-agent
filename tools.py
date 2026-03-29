import ssl
import socket
import time
import requests
import json
from datetime import datetime
from dotenv import load_dotenv
import os

load_dotenv()


def subdomain_enum(domain):
    """Query crt.sh for subdomains via certificate transparency logs."""
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        resp = requests.get(url, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        subdomains = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.split("\n"):
                sub = sub.strip().lstrip("*.")
                if sub and domain in sub:
                    subdomains.add(sub)
        result = sorted(subdomains)
        return {"subdomains": result, "count": len(result)}
    except requests.exceptions.RequestException as e:
        return {"error": f"Unreachable: {str(e)}", "subdomains": [], "count": 0}
    except Exception as e:
        return {"error": str(e), "subdomains": [], "count": 0}


def tech_fingerprint(domain):
    """HTTP GET the domain and extract technology indicators from headers."""
    try:
        url = f"https://{domain}"
        resp = requests.get(url, timeout=5, allow_redirects=True)
        headers = resp.headers
        techs = {}
        if "Server" in headers:
            techs["server"] = headers["Server"]
        if "X-Powered-By" in headers:
            techs["x_powered_by"] = headers["X-Powered-By"]
        if "Content-Type" in headers:
            techs["content_type"] = headers["Content-Type"]
        if "X-Generator" in headers:
            techs["generator"] = headers["X-Generator"]
        if "X-Framework" in headers:
            techs["framework"] = headers["X-Framework"]
        cookies = list(resp.cookies.keys())
        if cookies:
            techs["cookies"] = cookies
        # Check for common fingerprint markers in body
        body = resp.text[:5000]
        markers = {
            "WordPress": "wp-content",
            "Drupal": "drupal",
            "Joomla": "joomla",
            "React": "react",
            "Angular": "ng-version",
            "jQuery": "jquery",
            "Bootstrap": "bootstrap",
        }
        detected = []
        for name, marker in markers.items():
            if marker.lower() in body.lower():
                detected.append(name)
        if detected:
            techs["detected_frameworks"] = detected
        techs["status_code"] = resp.status_code
        techs["final_url"] = resp.url
        return techs
    except requests.exceptions.SSLError:
        # Fallback to HTTP
        try:
            url = f"http://{domain}"
            resp = requests.get(url, timeout=5, allow_redirects=True)
            headers = resp.headers
            techs = {"note": "SSL failed, used HTTP fallback"}
            if "Server" in headers:
                techs["server"] = headers["Server"]
            if "X-Powered-By" in headers:
                techs["x_powered_by"] = headers["X-Powered-By"]
            techs["status_code"] = resp.status_code
            return techs
        except Exception as e:
            return {"error": f"Unreachable: {str(e)}"}
    except requests.exceptions.ConnectionError as e:
        return {"error": f"Unreachable: {str(e)}"}
    except requests.exceptions.Timeout:
        return {"error": "Unreachable: Connection timed out"}
    except Exception as e:
        return {"error": str(e)}


def ssl_inspector(domain):
    """Connect to port 443 and extract SSL certificate details."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        not_after = cert.get("notAfter", "")
        expire_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expire_dt - datetime.utcnow()).days

        sans = []
        for typ, val in cert.get("subjectAltName", []):
            if typ == "DNS":
                sans.append(val)

        return {
            "issuer": issuer.get("organizationName", str(issuer)),
            "subject": subject.get("commonName", str(subject)),
            "not_after": not_after,
            "days_until_expiry": days_left,
            "expiry_status": "EXPIRED" if days_left < 0 else ("WARNING" if days_left < 30 else "OK"),
            "sans": sans[:10],
            "san_count": len(sans),
        }
    except ssl.SSLError as e:
        return {"error": f"SSL inspection failed: {str(e)}"}
    except socket.timeout:
        return {"error": "SSL inspection failed: Connection timed out"}
    except ConnectionRefusedError:
        return {"error": "SSL inspection failed: Port 443 refused"}
    except Exception as e:
        return {"error": f"SSL inspection failed: {str(e)}"}


def cve_lookup(tech_list):
    """Query NVD API for CVEs related to the given technologies."""
    if not tech_list:
        return {"cves": [], "note": "No technologies provided"}

    all_cves = []
    seen_ids = set()

    for tech in tech_list:
        if not tech or len(tech) < 3:
            continue
        try:
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={requests.utils.quote(tech)}&resultsPerPage=3"
            resp = requests.get(url, timeout=15)
            if resp.status_code == 429:
                time.sleep(2)
                resp = requests.get(url, timeout=15)
            if resp.status_code != 200:
                continue
            data = resp.json()
            for vuln in data.get("vulnerabilities", []):
                cve = vuln.get("cve", {})
                cve_id = cve.get("id", "")
                if cve_id in seen_ids:
                    continue
                seen_ids.add(cve_id)
                descriptions = cve.get("descriptions", [])
                desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")
                metrics = cve.get("metrics", {})
                score = None
                severity = "N/A"
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if metric_key in metrics and metrics[metric_key]:
                        m = metrics[metric_key][0]
                        cvss_data = m.get("cvssData", {})
                        score = cvss_data.get("baseScore")
                        severity = cvss_data.get("baseSeverity", m.get("baseSeverity", "N/A"))
                        break
                all_cves.append({
                    "id": cve_id,
                    "description": desc[:200],
                    "cvss_score": score,
                    "severity": severity,
                    "related_tech": tech,
                })
        except Exception:
            continue

    all_cves.sort(key=lambda x: (x.get("cvss_score") or 0), reverse=True)
    return {"cves": all_cves[:10], "count": len(all_cves)}


def breach_check(domain):
    """Check HaveIBeenPwned for breaches associated with the domain."""
    try:
        url = "https://haveibeenpwned.com/api/v3/breaches"
        headers = {"User-Agent": "ARIA-SecurityAgent/1.0"}
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        all_breaches = resp.json()
        matched = []
        domain_lower = domain.lower()
        for breach in all_breaches:
            breach_domain = breach.get("Domain", "").lower()
            if breach_domain == domain_lower or breach_domain.endswith("." + domain_lower):
                matched.append({
                    "name": breach.get("Name"),
                    "breach_date": breach.get("BreachDate"),
                    "pwn_count": breach.get("PwnCount"),
                    "data_classes": breach.get("DataClasses", [])[:5],
                    "description": breach.get("Description", "")[:150],
                })
        if matched:
            return {"breaches": matched, "count": len(matched)}
        return {"breaches": [], "count": 0, "note": "No breaches found for this domain"}
    except requests.exceptions.RequestException as e:
        return {"error": f"Breach check failed: {str(e)}", "breaches": []}
    except Exception as e:
        return {"error": str(e), "breaches": []}


def mitre_mapper(findings_summary):
    """Use Claude to map findings to MITRE ATT&CK techniques."""
    import anthropic
    try:
        client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
        message = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=1024,
            system=(
                "You are a MITRE ATT&CK expert. Given these security findings, identify the top 3-5 "
                "relevant MITRE ATT&CK techniques. For each return: Technique ID, Name, Tactic, and "
                "one sentence why it applies. Be concise. Respond in JSON format as a list of objects "
                "with keys: technique_id, name, tactic, reason."
            ),
            messages=[{"role": "user", "content": findings_summary}],
        )
        raw = message.content[0].text.strip()
        # Strip markdown code fences if present
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        techniques = json.loads(raw.strip())
        return {"techniques": techniques}
    except json.JSONDecodeError as e:
        return {"techniques": [], "error": f"Parse error: {str(e)}", "raw": raw}
    except Exception as e:
        return {"techniques": [], "error": str(e)}

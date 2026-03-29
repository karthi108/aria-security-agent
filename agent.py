import os
import json
import anthropic
from dotenv import load_dotenv
from tools import (
    subdomain_enum,
    tech_fingerprint,
    ssl_inspector,
    cve_lookup,
    breach_check,
    mitre_mapper,
)

load_dotenv()

TOOL_REGISTRY = {
    "subdomain_enum": subdomain_enum,
    "tech_fingerprint": tech_fingerprint,
    "ssl_inspector": ssl_inspector,
    "cve_lookup": cve_lookup,
    "breach_check": breach_check,
    "mitre_mapper": mitre_mapper,
}

TOOL_SCHEMAS = [
    {
        "name": "subdomain_enum",
        "description": "Enumerate subdomains for a domain using certificate transparency logs via crt.sh.",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "The target domain, e.g. example.com"}
            },
            "required": ["domain"],
        },
    },
    {
        "name": "tech_fingerprint",
        "description": "Fingerprint the web technologies used by a domain via HTTP headers and body analysis.",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "The target domain, e.g. example.com"}
            },
            "required": ["domain"],
        },
    },
    {
        "name": "ssl_inspector",
        "description": "Inspect the SSL/TLS certificate of a domain: issuer, expiry, SANs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "The target domain, e.g. example.com"}
            },
            "required": ["domain"],
        },
    },
    {
        "name": "cve_lookup",
        "description": "Look up known CVEs for a list of technologies using the NVD database.",
        "input_schema": {
            "type": "object",
            "properties": {
                "tech_list": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of technology names to look up CVEs for",
                }
            },
            "required": ["tech_list"],
        },
    },
    {
        "name": "breach_check",
        "description": "Check if a domain has appeared in any known data breaches via HaveIBeenPwned.",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "The target domain, e.g. example.com"}
            },
            "required": ["domain"],
        },
    },
    {
        "name": "mitre_mapper",
        "description": "Map security findings to MITRE ATT&CK techniques using AI analysis.",
        "input_schema": {
            "type": "object",
            "properties": {
                "findings_summary": {
                    "type": "string",
                    "description": "A text summary of all security findings discovered so far",
                }
            },
            "required": ["findings_summary"],
        },
    },
]

SYSTEM_PROMPT = (
    "You are ARIA, an autonomous cybersecurity recon agent. Given a target domain, you must "
    "investigate it using available tools and produce a threat briefing. Think step by step. "
    "For each step, decide which tool to call next based on previous results. "
    "Run all 6 tools: subdomain_enum, tech_fingerprint, ssl_inspector, cve_lookup, breach_check, "
    "and mitre_mapper. Call them in a logical order — tech_fingerprint before cve_lookup so you "
    "know what technologies to search for. Call mitre_mapper last with a summary of all findings. "
    "After all tools have run, produce a final spoken summary under 100 words starting with "
    "'Investigation complete.' followed by key findings and risk level: Low / Medium / High."
)


def run_investigation(target, progress_callback=None):
    """
    Run the full ARIA ReAct investigation loop against the given target domain.
    Returns: { "summary": str, "findings": dict, "mitre": list }
    """
    client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
    findings = {}
    messages = [{"role": "user", "content": f"Investigate this target: {target}"}]

    max_iterations = 8
    iterations = 0

    while iterations < max_iterations:
        iterations += 1
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=4096,
            system=SYSTEM_PROMPT,
            tools=TOOL_SCHEMAS,
            messages=messages,
        )

        # Add assistant response to messages
        messages.append({"role": "assistant", "content": response.content})

        # Check stop reason
        if response.stop_reason == "end_turn":
            # Extract final text summary
            summary_text = ""
            for block in response.content:
                if hasattr(block, "text"):
                    summary_text += block.text
            break

        if response.stop_reason != "tool_use":
            break

        # Process all tool calls in this response
        tool_results = []
        for block in response.content:
            if block.type != "tool_use":
                continue

            tool_name = block.name
            tool_input = block.input

            if progress_callback:
                progress_callback(tool_name, "running")

            # Execute the tool
            try:
                func = TOOL_REGISTRY.get(tool_name)
                if func is None:
                    result = {"error": f"Unknown tool: {tool_name}"}
                else:
                    result = func(**tool_input)
            except Exception as e:
                result = {"error": str(e)}

            findings[tool_name] = result

            if progress_callback:
                progress_callback(tool_name, "done", result)

            tool_results.append({
                "type": "tool_result",
                "tool_use_id": block.id,
                "content": json.dumps(result),
            })

        # Add tool results to messages
        messages.append({"role": "user", "content": tool_results})

    # Extract final summary from last assistant message
    summary_text = ""
    for msg in reversed(messages):
        if msg["role"] == "assistant":
            content = msg["content"]
            if isinstance(content, list):
                for block in content:
                    if hasattr(block, "text") and block.text:
                        summary_text = block.text
                        break
            elif isinstance(content, str):
                summary_text = content
            if summary_text:
                break

    # Extract MITRE techniques from findings
    mitre_data = findings.get("mitre_mapper", {})
    techniques = mitre_data.get("techniques", []) if isinstance(mitre_data, dict) else []

    return {
        "summary": summary_text,
        "findings": findings,
        "mitre": techniques,
        "target": target,
        "iterations": iterations,
    }

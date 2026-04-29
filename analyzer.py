"""
analyzer.py — Local AI-Powered Threat Analyzer
Uses Ollama (local LLM runner) to analyze CVE entries and produce:
- Plain-English summaries
- Severity classifications with rationale
- Actionable remediation steps
- Affected asset categories

Requires Ollama running locally: https://ollama.com
"""

import json
import time
import urllib.request
import urllib.error


OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3"

SYSTEM_PROMPT = """You are a senior cybersecurity analyst specializing in vulnerability triage.
Analyze the CVE entry provided and return ONLY a valid JSON object with exactly these fields:
{
  "summary": "2-3 sentence plain-English explanation of the vulnerability",
  "attack_vector": "How an attacker exploits this",
  "impact": "What the attacker achieves if successful",
  "affected_asset_types": ["list", "of", "asset", "categories"],
  "exploitability": "LOW or MEDIUM or HIGH or CRITICAL",
  "priority": "P1 or P2 or P3 or P4",
  "priority_rationale": "One sentence explaining the priority",
  "remediation": ["Step 1", "Step 2", "Step 3"],
  "detection_hints": "What to look for in logs to detect exploitation",
  "threat_actor_relevance": "Which attacker types are likely to exploit this"
}

Priority definitions:
- P1: CVSS >= 9.0 with network vector, no auth required. Patch within 24 hours.
- P2: CVSS >= 7.0 with high exploitability. Patch within 7 days.
- P3: CVSS >= 4.0 or complex exploitation. Patch within 30 days.
- P4: Low impact or significant prerequisites. Patch in next cycle.

Return ONLY the JSON object. No markdown, no explanation, no extra text."""


def _call_ollama(prompt: str) -> str:
    """Send a prompt to the local Ollama instance and return the response text."""
    payload = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "system": SYSTEM_PROMPT
    }).encode("utf-8")

    req = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=120) as response:
        result = json.loads(response.read().decode("utf-8"))
        return result.get("response", "")


def _parse_response(raw: str) -> dict:
    """Extract and parse JSON from the model response, stripping fences if present."""
    raw = raw.strip()

    if "```" in raw:
        parts = raw.split("```")
        for part in parts:
            part = part.strip()
            if part.startswith("json"):
                part = part[4:].strip()
            if part.startswith("{"):
                raw = part
                break

    start = raw.find("{")
    end = raw.rfind("}") + 1
    if start != -1 and end > start:
        raw = raw[start:end]

    return json.loads(raw)


def _fallback_analysis(error: str) -> dict:
    """Return a safe fallback dict when analysis fails."""
    return {
        "summary": "Analysis could not be completed automatically.",
        "attack_vector": "Unknown — review manually",
        "impact": "Unknown — review manually",
        "affected_asset_types": [],
        "exploitability": "UNKNOWN",
        "priority": "P3",
        "priority_rationale": "Defaulted due to analysis error. Manual review required.",
        "remediation": ["Review CVE details and apply vendor patch."],
        "detection_hints": "Check vendor security advisories.",
        "threat_actor_relevance": "Unknown",
        "_error": error
    }


class ThreatAnalyzer:
    """Analyzes threat intelligence entries using a local Ollama LLM."""

    def analyze_single(self, entry: dict) -> dict:
        """
        Analyze a single CVE entry with the local LLM.
        Returns the original entry enriched with an 'analysis' field.
        """
        prompt = f"""Analyze this CVE and return structured intelligence as JSON:

CVE ID: {entry.get('id', 'UNKNOWN')}
Published: {entry.get('published', 'Unknown')}
CVSS Score: {entry.get('cvss_score', 'Unknown')}
Severity: {entry.get('severity', 'Unknown')}
Affected Products: {', '.join(entry.get('affected_products', [])) or 'Unknown'}

Description:
{entry.get('description', 'No description available.')}"""

        try:
            raw = _call_ollama(prompt)
            analysis = _parse_response(raw)
        except urllib.error.URLError:
            analysis = _fallback_analysis(
                "Ollama not reachable. Is it running? Try: ollama serve"
            )
        except json.JSONDecodeError as e:
            analysis = _fallback_analysis(f"JSON parse error: {e}")
        except Exception as e:
            analysis = _fallback_analysis(str(e))

        return {**entry, "analysis": analysis}

    def analyze_batch(self, entries: list, delay: float = 0.3) -> list:
        """Analyze a list of CVE entries sequentially."""
        results = []
        total = len(entries)

        for i, entry in enumerate(entries, 1):
            cve_id = entry.get("id", f"Entry {i}")
            print(f"  [{i}/{total}] Analyzing {cve_id}...", end=" ", flush=True)

            result = self.analyze_single(entry)
            priority = result.get("analysis", {}).get("priority", "?")
            print(f"→ {priority}")

            results.append(result)

            if i < total:
                time.sleep(delay)

        return results

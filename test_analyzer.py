"""
test_analyzer.py — Tests for the ThreatAnalyzer module
Uses mocking so Ollama does NOT need to be running.
Run with: python -m pytest tests/ -v
"""

import json
import os
import sys
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from analyzer import ThreatAnalyzer, _parse_response, _fallback_analysis


MOCK_ANALYSIS = {
    "summary": "A critical RCE vulnerability in Ivanti Connect Secure.",
    "attack_vector": "Network, requires administrator authentication",
    "impact": "Remote code execution with root privileges",
    "affected_asset_types": ["VPN appliances"],
    "exploitability": "HIGH",
    "priority": "P1",
    "priority_rationale": "CVSS 9.1 with active exploitation.",
    "remediation": ["Apply Ivanti patches immediately.", "Restrict admin access."],
    "detection_hints": "Monitor admin API calls in Connect Secure logs.",
    "threat_actor_relevance": "Nation-state actors and ransomware operators"
}

SAMPLE_ENTRY = {
    "id": "CVE-2024-21887",
    "description": "A command injection vulnerability in Ivanti Connect Secure.",
    "published": "2024-01-12",
    "severity": "CRITICAL",
    "cvss_score": 9.1,
    "affected_products": ["Ivanti Connect Secure"],
    "references": ["https://www.ivanti.com/blog/security-update"]
}


def make_mock_ollama(response_json: dict):
    """Patch _call_ollama to return a given dict as JSON string."""
    return patch("analyzer._call_ollama", return_value=json.dumps(response_json))


class TestParseResponse:
    def test_parses_clean_json(self):
        raw = json.dumps(MOCK_ANALYSIS)
        result = _parse_response(raw)
        assert result["priority"] == "P1"

    def test_strips_markdown_fences(self):
        raw = f"```json\n{json.dumps(MOCK_ANALYSIS)}\n```"
        result = _parse_response(raw)
        assert result["priority"] == "P1"

    def test_extracts_json_from_surrounding_text(self):
        raw = f"Here is the analysis:\n{json.dumps(MOCK_ANALYSIS)}\nDone."
        result = _parse_response(raw)
        assert result["summary"] is not None


class TestFallbackAnalysis:
    def test_fallback_has_required_keys(self):
        result = _fallback_analysis("test error")
        for key in ["summary", "priority", "remediation", "_error"]:
            assert key in result

    def test_fallback_captures_error_message(self):
        result = _fallback_analysis("connection refused")
        assert "connection refused" in result["_error"]

    def test_fallback_priority_is_p3(self):
        result = _fallback_analysis("error")
        assert result["priority"] == "P3"


class TestThreatAnalyzer:

    def test_analyze_single_enriches_entry(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert "analysis" in result
        assert result["id"] == "CVE-2024-21887"

    def test_analysis_has_required_fields(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        for field in ["summary", "attack_vector", "impact", "exploitability",
                      "priority", "priority_rationale", "remediation",
                      "detection_hints", "threat_actor_relevance"]:
            assert field in result["analysis"], f"Missing field: {field}"

    def test_priority_is_valid(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert result["analysis"]["priority"] in {"P1", "P2", "P3", "P4"}

    def test_exploitability_is_valid(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert result["analysis"]["exploitability"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}

    def test_remediation_is_non_empty_list(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert isinstance(result["analysis"]["remediation"], list)
        assert len(result["analysis"]["remediation"]) > 0

    def test_original_fields_preserved(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert result["id"] == SAMPLE_ENTRY["id"]
        assert result["cvss_score"] == SAMPLE_ENTRY["cvss_score"]
        assert result["severity"] == SAMPLE_ENTRY["severity"]

    def test_ollama_unavailable_returns_fallback(self):
        import urllib.error
        with patch("analyzer._call_ollama", side_effect=urllib.error.URLError("refused")):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert "analysis" in result
        assert "_error" in result["analysis"]

    def test_malformed_json_returns_fallback(self):
        with patch("analyzer._call_ollama", return_value="not json at all"):
            analyzer = ThreatAnalyzer()
            result = analyzer.analyze_single(SAMPLE_ENTRY)
        assert "_error" in result["analysis"]

    def test_analyze_batch_processes_all_entries(self):
        with make_mock_ollama(MOCK_ANALYSIS):
            analyzer = ThreatAnalyzer()
            results = analyzer.analyze_batch([SAMPLE_ENTRY, SAMPLE_ENTRY], delay=0)
        assert len(results) == 2
        for r in results:
            assert "analysis" in r

    def test_analyze_batch_empty_input(self):
        analyzer = ThreatAnalyzer()
        results = analyzer.analyze_batch([], delay=0)
        assert results == []

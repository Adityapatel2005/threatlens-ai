# ThreatLens AI

Ingests CVE threat feeds and uses a local AI model to generate plain-English summaries, P1–P4 priority triage, remediation steps, and detection hints. Runs fully offline — no API keys, no costs.

---

## Requirements

- Python 3.11+
- [Ollama](https://ollama.com) (free local LLM runner)

---

## Setup

### Step 1 — Install Ollama

Go to [ollama.com](https://ollama.com) and download the installer for your OS (Mac, Windows, or Linux). Run the installer.

### Step 2 — Download the AI model

Open a terminal and run:

```bash
ollama pull llama3
```

This downloads the Llama 3 model (~4GB). Only needs to be done once.

### Step 3 — Start Ollama

```bash
ollama serve
```

Leave this running in a terminal tab. Ollama must be running whenever you use the project.

### Step 4 — Clone the repo and install Python dependencies

Open a second terminal tab:

```bash
git clone https://github.com/Adityapatel2005/threatlens-ai.git
cd threatlens-ai
pip install -r requirements.txt
```

---

## Running the Project

### Option A — Sample data (built-in, always works)

```bash
python src/main.py --source sample --limit 3
```

### Option B — Local feed file

```bash
python src/main.py --source file --file data/sample_feeds/example_feed.json
```

### Option C — Live CVEs from NVD API

```bash
python src/main.py --source nvd --limit 5
```

### Save output as Markdown

```bash
python src/main.py --source sample --output markdown --outfile report.md
```

### Save output as JSON

```bash
python src/main.py --source sample --output json --outfile report.json
```

---

## Running the Tests

The tests use mocked responses — **Ollama does not need to be running** to run tests.

```bash
python -m pytest tests/ -v
```

Expected output:

```
tests/test_analyzer.py::TestParseResponse::test_parses_clean_json               PASSED
tests/test_analyzer.py::TestParseResponse::test_strips_markdown_fences          PASSED
tests/test_analyzer.py::TestParseResponse::test_extracts_json_from_surrounding_text PASSED
tests/test_analyzer.py::TestFallbackAnalysis::test_fallback_has_required_keys   PASSED
tests/test_analyzer.py::TestFallbackAnalysis::test_fallback_captures_error_message PASSED
tests/test_analyzer.py::TestFallbackAnalysis::test_fallback_priority_is_p3      PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_analyze_single_enriches_entry  PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_analysis_has_required_fields   PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_priority_is_valid              PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_exploitability_is_valid        PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_remediation_is_non_empty_list  PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_original_fields_preserved      PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_ollama_unavailable_returns_fallback PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_malformed_json_returns_fallback PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_analyze_batch_processes_all_entries PASSED
tests/test_analyzer.py::TestThreatAnalyzer::test_analyze_batch_empty_input      PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_returns_list        PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_default_limit       PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_custom_limit        PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_entry_has_required_fields PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_cve_id_format       PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_severity_valid      PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_cvss_in_range       PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_sample_affected_products_is_list PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_file_from_list             PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_file_from_dict_with_entries_key PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_file_respects_limit        PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_file_not_found_raises      PASSED
tests/test_ingestion.py::TestFeedIngester::test_load_file_invalid_format_raises PASSED
tests/test_ingestion.py::TestFeedIngester::test_example_feed_file_loads         PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_output_is_string     PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_contains_cve_ids     PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_contains_priority    PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_contains_triage_summary PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_contains_remediation PASSED
tests/test_reporter.py::TestReportGenerator::test_terminal_contains_detection_hints PASSED
tests/test_reporter.py::TestReportGenerator::test_markdown_output_is_string     PASSED
tests/test_reporter.py::TestReportGenerator::test_markdown_has_h1_header        PASSED
tests/test_reporter.py::TestReportGenerator::test_markdown_contains_cve_ids     PASSED
tests/test_reporter.py::TestReportGenerator::test_markdown_has_triage_table     PASSED
tests/test_reporter.py::TestReportGenerator::test_markdown_has_remediation_section PASSED
tests/test_reporter.py::TestReportGenerator::test_json_output_is_valid_json     PASSED
tests/test_reporter.py::TestReportGenerator::test_json_has_generated_at         PASSED
tests/test_reporter.py::TestReportGenerator::test_json_has_entry_count          PASSED
tests/test_reporter.py::TestReportGenerator::test_json_triage_summary_correct   PASSED
tests/test_reporter.py::TestReportGenerator::test_json_has_vulnerabilities_list PASSED
tests/test_reporter.py::TestReportGenerator::test_json_preserves_analysis_field PASSED
tests/test_reporter.py::TestReportGenerator::test_empty_entries_does_not_crash  PASSED
tests/test_reporter.py::TestReportGenerator::test_entry_missing_analysis_does_not_crash PASSED

49 passed in Xs
```

---

## Project Structure

```
threatlens-ai/
├── src/
│   ├── main.py          # CLI entry point
│   ├── ingestion.py     # Feed ingestion (NVD API, file, sample data)
│   ├── analyzer.py      # Local AI analysis via Ollama
│   └── reporter.py      # Output formatting (terminal / JSON / markdown)
├── data/
│   └── sample_feeds/
│       └── example_feed.json
├── tests/
│   ├── test_analyzer.py
│   ├── test_ingestion.py
│   └── test_reporter.py
├── requirements.txt
└── README.md
```

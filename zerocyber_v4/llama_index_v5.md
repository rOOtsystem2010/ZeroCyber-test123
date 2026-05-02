# Security Scan Report - ZeroCyber-SLM v4.0
## Generated: 2026-04-30T10:14:42.830895

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 1 |
| Critical | 1 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Files Scanned | 2174 |
| Files Skipped | 1654 |
| Scan Duration | 46.02s |

---

## Source Code Vulnerabilities

### 1. CRITICAL - Code Injection via exec | Source: EXTERNAL (line 338)

**ID:** `ZCS-CI-0744197b` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 0.95 (Risk Score) | **Confidence:** MEDIUM
**Location:** `..\llama_index\llama-index-integrations\program\llama-index-program-evaporate\llama_index\program\evaporate\extractor.py:360:20`
**Function:** `run_fn_on_nodes` | **Class:** `EvaporateExtractor`

#### Vulnerable Code
```python
    357 |             sandbox = _build_sandbox(node.get_content())
    358 |             try:
    359 |                 with time_limit(1):
>>> 360 |                     exec(fn_str, sandbox)
    361 |                     exec(
    362 |                         f"__result__ = get_{function_field}_field(node_text)",
    363 |                         sandbox,
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---


# Security Scan Report - ZeroCyber-SLM v4.0
## Generated: 2026-04-30T10:11:23.276035

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 2 |
| Critical | 2 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Files Scanned | 1 |
| Files Skipped | 0 |
| Scan Duration | 0.00s |

---

## Source Code Vulnerabilities

### 1. CRITICAL - Code Injection via eval | Source: EXTERNAL (line 7)

**ID:** `ZCS-CI-86ca8557` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\vuln_sample.py:8:13`
**Function:** `bad_eval` | **Class:** `N/A`

#### Vulnerable Code
```python
      5 | # Should be detected: eval with user input
      6 | def bad_eval():
      7 |     user_input = input("Enter code: ")
>>>   8 |     result = eval(user_input)
      9 | 
     10 | # Should be detected: os.system with request args
     11 | def bad_cmd():
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---

### 2. CRITICAL - Command Injection via os.system | Source: EXTERNAL (line 12)

**ID:** `ZCS-CMD-c6e52c7c` | **Type:** Command Injection | **CWE:** CWE-78
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\vuln_sample.py:13:4`
**Function:** `bad_cmd` | **Class:** `N/A`

#### Vulnerable Code
```python
     10 | # Should be detected: os.system with request args
     11 | def bad_cmd():
     12 |     cmd = request.args.get('cmd')
>>>  13 |     os.system(cmd)
     14 | 
     15 | # Should NOT be detected: eval with constant
     16 | def safe_eval():
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---


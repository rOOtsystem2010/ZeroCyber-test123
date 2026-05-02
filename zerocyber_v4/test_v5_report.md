# Security Scan Report - ZeroCyber-SLM v4.0
## Generated: 2026-04-30T10:06:41.607735

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 4 |
| Critical | 4 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Files Scanned | 1 |
| Files Skipped | 0 |
| Scan Duration | 0.01s |

---

## Source Code Vulnerabilities

### 1. CRITICAL - Code Injection via eval | Source: EXTERNAL (line 21)

**ID:** `ZCS-CI-9f7ab70a` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\test_real_project\app.py:22:13`
**Function:** `eval_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     19 | def eval_endpoint():
     20 |     """Code Injection - eval on user input"""
     21 |     code = request.args.get('code', '')
>>>  22 |     result = eval(code)  # VULNERABLE
     23 |     return str(result)
     24 | 
     25 | @app.route('/exec')
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---

### 2. CRITICAL - Code Injection via exec | Source: EXTERNAL (line 21)

**ID:** `ZCS-CI-dd9b3b31` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\test_real_project\app.py:29:4`
**Function:** `exec_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     26 | def exec_endpoint():
     27 |     """Code Injection - exec on user input"""
     28 |     code = request.args.get('code', '')
>>>  29 |     exec(code)  # VULNERABLE
     30 |     return "Executed"
     31 | 
     32 | @app.route('/cmd')
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---

### 3. CRITICAL - Command Injection via os.system | Source: EXTERNAL (line 35)

**ID:** `ZCS-CMD-bcd0eb3c` | **Type:** Command Injection | **CWE:** CWE-78
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\test_real_project\app.py:36:13`
**Function:** `cmd_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     33 | def cmd_endpoint():
     34 |     """Command Injection - os.system"""
     35 |     cmd = request.args.get('cmd', '')
>>>  36 |     result = os.system(cmd)  # VULNERABLE
     37 |     return str(result)
     38 | 
     39 | @app.route('/deserialize')
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---

### 4. CRITICAL - Command Injection via subprocess.run | Source: EXTERNAL (line 35)

**ID:** `ZCS-CMD-05375c45` | **Type:** Command Injection | **CWE:** CWE-78
**CVSS:** 0.95 (Risk Score) | **Confidence:** HIGH
**Location:** `..\test_real_project\app.py:70:13`
**Function:** `subprocess_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     67 | def subprocess_endpoint():
     68 |     """Command Injection - subprocess with shell=True"""
     69 |     cmd = request.args.get('cmd', '')
>>>  70 |     result = subprocess.run(cmd, shell=True, capture_output=True)  # VULNERABLE
     71 |     return str(result.stdout)
     72 | 
     73 | if __name__ == '__main__':
```

#### Context Analysis
- **Risk Score:** 0.95
- **Test File:** No
- **Withdrawn:** No

---


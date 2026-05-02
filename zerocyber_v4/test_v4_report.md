# Security Scan Report - ZeroCyber-SLM v4.0
## Generated: 2026-04-30T09:11:50.683062

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 5 |
| Critical | 5 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Files Scanned | 1 |
| Files Skipped | 0 |
| Scan Duration | 0.00s |

---

## Source Code Vulnerabilities

### 1. CRITICAL - eval usage detected

**ID:** `ZCS-CI-9f7ab70a` | **Type:** CRITICAL | **CWE:** CWE-94
**CVSS:** 1.00 (Risk Score) | **Confidence:** HIGH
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
- **Risk Score:** 1.00
- **Test File:** No
- **Withdrawn:** No

---

### 2. CRITICAL - exec usage detected

**ID:** `ZCS-CI-dd9b3b31` | **Type:** CRITICAL | **CWE:** CWE-94
**CVSS:** 1.00 (Risk Score) | **Confidence:** HIGH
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
- **Risk Score:** 1.00
- **Test File:** No
- **Withdrawn:** No

---

### 3. CRITICAL - os.system usage detected

**ID:** `ZCS-CMD-bcd0eb3c` | **Type:** CRITICAL | **CWE:** CWE-78
**CVSS:** 1.00 (Risk Score) | **Confidence:** HIGH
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
- **Risk Score:** 1.00
- **Test File:** No
- **Withdrawn:** No

---

### 4. CRITICAL - pickle.loads usage detected

**ID:** `ZCS-CI-c8591916` | **Type:** CRITICAL | **CWE:** CWE-502
**CVSS:** 1.00 (Risk Score) | **Confidence:** HIGH
**Location:** `..\test_real_project\app.py:45:10`
**Function:** `deserialize_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     42 |     data = request.args.get('data', '')
     43 |     import base64
     44 |     decoded = base64.b64decode(data)
>>>  45 |     obj = pickle.loads(decoded)  # VULNERABLE
     46 |     return str(obj)
     47 | 
     48 | @app.route('/sql')
```

#### Context Analysis
- **Risk Score:** 1.00
- **Test File:** No
- **Withdrawn:** No

---

### 5. CRITICAL - subprocess.run usage detected

**ID:** `ZCS-CMD-05375c45` | **Type:** CRITICAL | **CWE:** CWE-78
**CVSS:** 1.00 (Risk Score) | **Confidence:** HIGH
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
- **Risk Score:** 1.00
- **Test File:** No
- **Withdrawn:** No

---


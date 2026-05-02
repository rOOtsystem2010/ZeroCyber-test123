# Security Scan Report - ZeroCyber-SLM v3.0 Professional
## Generated: 2026-04-29T11:07:10.808246

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 9 |
| Critical | 7 |
| High | 2 |
| Medium | 0 |
| Low | 0 |
| Files Scanned | 1 |
| Files Skipped | 0 |
| True Positives | 9 |
| False Positives Filtered | 0 |
| Precision | 100.0% |

---

### 1. CRITICAL - Arbitrary Code Execution via eval()

**ID:** `ZCS-CI-e634cf5f` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:22:13`
**Function:** `eval_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     17 | 
     18 | @app.route('/eval')
     19 | def eval_endpoint():
     20 |     """Code Injection - eval on user input"""
     21 |     code = request.args.get('code', '')
>>>  22 |     result = eval(code)  # VULNERABLE
     23 |     return str(result)
     24 | 
     25 | @app.route('/exec')
     26 | def exec_endpoint():
     27 |     """Code Injection - exec on user input"""
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import eval_endpoint
payload = "__import__('os').system('id')"
print("[+] Calling eval_endpoint with payload")
try:
    eval_endpoint(payload) if callable(eval_endpoint) else eval(payload)
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker finds eval_endpoint() accepts input at line 22.
- 2. Payload: __import__('os').system('id')
- 3. eval() executes without restriction.
- 4. Full system compromise achieved.

#### Suggested Patch
```python
# SECURE FIX
import ast
result = ast.literal_eval(user_input)
```

---

### 2. CRITICAL - Arbitrary Code Execution via exec()

**ID:** `ZCS-CI-821308b1` | **Type:** Code Injection | **CWE:** CWE-94
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:29:4`
**Function:** `exec_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     24 | 
     25 | @app.route('/exec')
     26 | def exec_endpoint():
     27 |     """Code Injection - exec on user input"""
     28 |     code = request.args.get('code', '')
>>>  29 |     exec(code)  # VULNERABLE
     30 |     return "Executed"
     31 | 
     32 | @app.route('/cmd')
     33 | def cmd_endpoint():
     34 |     """Command Injection - os.system"""
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import exec_endpoint
payload = "__import__('os').system('id')"
print("[+] Calling exec_endpoint with payload")
try:
    exec_endpoint(payload) if callable(exec_endpoint) else eval(payload)
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker finds exec_endpoint() accepts input at line 29.
- 2. Payload: __import__('os').system('id')
- 3. eval() executes without restriction.
- 4. Full system compromise achieved.

#### Suggested Patch
```python
# SECURE FIX
import ast
result = ast.literal_eval(user_input)
```

---

### 3. CRITICAL - Command Injection via os.system()

**ID:** `ZCS-CMD-49878587` | **Type:** Command Injection | **CWE:** CWE-78
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:36:13`
**Function:** `cmd_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     31 | 
     32 | @app.route('/cmd')
     33 | def cmd_endpoint():
     34 |     """Command Injection - os.system"""
     35 |     cmd = request.args.get('cmd', '')
>>>  36 |     result = os.system(cmd)  # VULNERABLE
     37 |     return str(result)
     38 | 
     39 | @app.route('/deserialize')
     40 | def deserialize_endpoint():
     41 |     """Insecure Deserialization - pickle"""
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys, os
sys.path.insert(0, r"test_real_project")
from app import cmd_endpoint
payload = "echo pwned || whoami"
try:
    cmd_endpoint(payload) if callable(cmd_endpoint) else os.system(payload)
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker finds cmd_endpoint() passes input to os.system() at line 36.
- 2. Payload: ; cat /etc/passwd
- 3. Shell executes injected commands.
- 4. Server compromise achieved.

#### Suggested Patch
```python
# SECURE FIX
import subprocess
subprocess.run([cmd, arg], shell=False)
```

---

### 4. CRITICAL - Insecure Deserialization via pickle

**ID:** `ZCS-DES-254eab8a` | **Type:** Insecure Deserialization | **CWE:** CWE-502
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:45:10`
**Function:** `deserialize_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     40 | def deserialize_endpoint():
     41 |     """Insecure Deserialization - pickle"""
     42 |     data = request.args.get('data', '')
     43 |     import base64
     44 |     decoded = base64.b64decode(data)
>>>  45 |     obj = pickle.loads(decoded)  # VULNERABLE
     46 |     return str(obj)
     47 | 
     48 | @app.route('/sql')
     49 | def sql_endpoint():
     50 |     """SQL Injection - string concatenation"""
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import pickle, base64
class P:
    def __reduce__(self):
        import os
        return (os.system, ("echo PWNED",))
print("[+] Payload: " + base64.b64encode(pickle.dumps(P())).decode())

```

#### Attack Scenario
- 1. Attacker finds deserialize_endpoint() deserializes untrusted data at line 45.
- 2. Crafts malicious pickle with __reduce__.
- 3. pickle.loads() triggers arbitrary code execution.
- 4. RCE achieved.

#### Suggested Patch
```python
# SECURE FIX
import json
obj = json.loads(data)
```

---

### 5. CRITICAL - Command Injection via subprocess(shell=True)

**ID:** `ZCS-CMD-f7e78487` | **Type:** Command Injection | **CWE:** CWE-78
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:70:13`
**Function:** `subprocess_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     65 | 
     66 | @app.route('/subprocess')
     67 | def subprocess_endpoint():
     68 |     """Command Injection - subprocess with shell=True"""
     69 |     cmd = request.args.get('cmd', '')
>>>  70 |     result = subprocess.run(cmd, shell=True, capture_output=True)  # VULNERABLE
     71 |     return str(result.stdout)
     72 | 
     73 | if __name__ == '__main__':
     74 |     app.run(debug=True)
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys, os
sys.path.insert(0, r"test_real_project")
from app import subprocess_endpoint
payload = "echo pwned || whoami"
try:
    subprocess_endpoint(payload) if callable(subprocess_endpoint) else os.system(payload)
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker finds subprocess_endpoint() passes input to os.system() at line 70.
- 2. Payload: ; cat /etc/passwd
- 3. Shell executes injected commands.
- 4. Server compromise achieved.

#### Suggested Patch
```python
# SECURE FIX
import subprocess
subprocess.run([cmd, arg], shell=False)
```

---

### 6. CRITICAL - SQL query concatenation

**ID:** `ZCS-SQL-e70fcc64` | **Type:** SQL Injection | **CWE:** CWE-89
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:53:0`
**Function:** `sql_endpoint` | **Class:** `N/A`

#### Vulnerable Code
```python
     48 | @app.route('/sql')
     49 | def sql_endpoint():
     50 |     """SQL Injection - string concatenation"""
     51 |     user_id = request.args.get('id', '')
     52 |     # Simulating SQL query
>>>  53 |     query = "SELECT * FROM users WHERE id = " + user_id  # VULNERABLE
     54 |     # In real code: cursor.execute(query)
     55 |     return f"Query: {query}"
     56 | 
     57 | @app.route('/read')
     58 | def read_file():
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import sql_endpoint
try:
    result = sql_endpoint("1 OR 1=1 --")
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker notices sql_endpoint() builds SQL via concatenation at line 53.
- 2. Payload: 1 UNION SELECT * FROM admins--
- 3. Database returns all admin credentials.
- 4. Full database compromise.

#### Suggested Patch
```python
# SECURE FIX
cursor.execute('SELECT * FROM t WHERE id=?', (user_id,))
```

---

### 7. HIGH - Hardcoded credential detected

**ID:** `ZCS-HC-362266af` | **Type:** Hardcoded Credentials | **CWE:** CWE-798
**CVSS:** 7.4 (`CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:15:0`
**Function:** `<module>` | **Class:** `N/A`

#### Vulnerable Code
```python
     10 | from flask import Flask, request
     11 | 
     12 | app = Flask(__name__)
     13 | 
     14 | # Hardcoded credentials
>>>  15 | API_KEY = "sk_live_1234567890abcdef"
     16 | SECRET_TOKEN = "secret_token_vulnerable_123"
     17 | 
     18 | @app.route('/eval')
     19 | def eval_endpoint():
     20 |     """Code Injection - eval on user input"""
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
# PoC for Hardcoded Credentials
```

#### Attack Scenario
- 1. Attacker gains source code access.
- 2. Discovers credential at line 15.
- 3. Authenticates to production systems.
- 4. Unauthorized data access.

#### Suggested Patch
```python
# SECURE FIX
import os
password = os.getenv('PASSWORD')
```

---

### 8. HIGH - Hardcoded credential detected

**ID:** `ZCS-HC-e1f981ef` | **Type:** Hardcoded Credentials | **CWE:** CWE-798
**CVSS:** 7.4 (`CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:16:0`
**Function:** `<module>` | **Class:** `N/A`

#### Vulnerable Code
```python
     11 | 
     12 | app = Flask(__name__)
     13 | 
     14 | # Hardcoded credentials
     15 | API_KEY = "sk_live_1234567890abcdef"
>>>  16 | SECRET_TOKEN = "secret_token_vulnerable_123"
     17 | 
     18 | @app.route('/eval')
     19 | def eval_endpoint():
     20 |     """Code Injection - eval on user input"""
     21 |     code = request.args.get('code', '')
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
# PoC for Hardcoded Credentials
```

#### Attack Scenario
- 1. Attacker gains source code access.
- 2. Discovers credential at line 16.
- 3. Authenticates to production systems.
- 4. Unauthorized data access.

#### Suggested Patch
```python
# SECURE FIX
import os
password = os.getenv('PASSWORD')
```

---

### 9. CRITICAL - Path Traversal via open()

**ID:** `ZCS-PT-5e63189d` | **Type:** Path Traversal | **CWE:** CWE-22
**CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | **Confidence:** HIGH
**Location:** `test_real_project\app.py:61:0`
**Function:** `read_file` | **Class:** `N/A`

#### Vulnerable Code
```python
     56 | 
     57 | @app.route('/read')
     58 | def read_file():
     59 |     """Path Traversal - open with user input"""
     60 |     filename = request.args.get('file', '')
>>>  61 |     f = open("/var/www/" + filename)  # VULNERABLE
     62 |     content = f.read()
     63 |     f.close()
     64 |     return content
     65 | 
     66 | @app.route('/subprocess')
```

#### Data Flow
No data flow analysis available

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import read_file
try:
    result = read_file("../../../etc/passwd")
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker observes read_file() opens user-controlled path at line 61.
- 2. Payload: ../../../etc/passwd
- 3. File read bypasses directory restrictions.
- 4. Sensitive data exposed.

#### Suggested Patch
```python
# SECURE FIX
from pathlib import Path
if not Path(path).resolve().is_relative_to(BASE): raise PermissionError
```

---

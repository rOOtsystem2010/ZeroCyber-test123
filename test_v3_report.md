# Security Scan Report - ZeroCyber-SLM v3.0 Professional
## Generated: 2026-04-29T11:25:28.897842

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

---

### 1. CRITICAL - Command Injection via os.system()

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

#### Data Flow Analysis (Interprocedural)
- **test_real_project\app.py:35**: `cmd = request.args.get('cmd', '')` - Variable 'cmd' assigned from Source: request.args.get()
- **test_real_project\app.py:36**: `    result = os.system(cmd)  # VULNERABLE` - Sink: os.system()

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import cmd_endpoint
# Simulating RHOSTS from exploit configuration
RHOSTS = "attacker-controlled.com; whoami"
try:
    cmd_endpoint(RHOSTS) if callable(cmd_endpoint) else print(f"Command injection with: {RHOSTS}")
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker identifies cmd_endpoint() at line 36 accepts user-controlled input.
- 2. Attacker sets RHOSTS or similar parameter to: 'target.com; malicious_command'
- 3. Variable is concatenated into command string without validation.
- 4. Command is executed with shell=True or similar.
- 5. Arbitrary command execution achieved.

#### Suggested Patch
```python
# SECURE FIX
import subprocess
# Use list of arguments instead of string concatenation
subprocess.run([command, arg1, arg2], shell=False)

# Or validate input against allowlist
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
if host not in ALLOWED_HOSTS:
    raise ValueError("Invalid host")

```

---

### 2. CRITICAL - Command Injection via subprocess.run(shell=True)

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

#### Data Flow Analysis (Interprocedural)
- **test_real_project\app.py:35**: `cmd = request.args.get('cmd', '')` - Variable 'cmd' assigned from Source: request.args.get()
- **test_real_project\app.py:69**: `cmd = request.args.get('cmd', '')` - Variable 'cmd' assigned from Source: request.args.get()
- **test_real_project\app.py:70**: `    result = subprocess.run(cmd, shell=True, capture_output=True)  # VULNERABLE` - Sink: subprocess.run(shell=True)

#### Proof-of-Concept (PoC)
```python
import sys
sys.path.insert(0, r"test_real_project")
from app import subprocess_endpoint
# Simulating RHOSTS from exploit configuration
RHOSTS = "attacker-controlled.com; whoami"
try:
    subprocess_endpoint(RHOSTS) if callable(subprocess_endpoint) else print(f"Command injection with: {RHOSTS}")
except Exception as e:
    print(f"[!] {e}")

```

#### Attack Scenario
- 1. Attacker identifies subprocess_endpoint() at line 70 accepts user-controlled input.
- 2. Attacker sets RHOSTS or similar parameter to: 'target.com; malicious_command'
- 3. Variable is concatenated into command string without validation.
- 4. Command is executed with shell=True or similar.
- 5. Arbitrary command execution achieved.

#### Suggested Patch
```python
# SECURE FIX
import subprocess
# Use list of arguments instead of string concatenation
subprocess.run([command, arg1, arg2], shell=False)

# Or validate input against allowlist
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
if host not in ALLOWED_HOSTS:
    raise ValueError("Invalid host")

```

---

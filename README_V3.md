# ZeroCyber-SLM v3.0 Professional

**Advanced Static Application Security Testing (SAST) Tool**

Compatible with industry standards: Bandit, Semgrep, CodeQL

---

## 🎯 Features

- **Multi-Language Support**: Python, JavaScript, TypeScript, Rust, Go
- **Advanced Vulnerability Detection**:
  - Code Injection (eval, exec, Function)
  - Command Injection (os.system, subprocess shell=True)
  - SQL Injection (raw queries, string concatenation)
  - Path Traversal (open without validation)
  - Insecure Deserialization (pickle, yaml, marshal)
  - Hardcoded Credentials (API keys, tokens, passwords)
- **Precise Location**: Exact line numbers, function/class names
- **Real PoC Generation**: Executable PoC scripts tied to actual code
- **CVSS v3.1 Scoring**: Full vector calculation with justification
- **Attack Scenarios**: 3-5 step realistic exploitation paths
- **Security Patches**: Ready-to-use secure code replacements
- **False Positive Detection**: Context-aware filtering
- **Multiprocessing**: Efficient scanning of large projects
- **Multiple Output Formats**: Markdown, JSON, huntr.com compatible

---

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/rOOtsystem2010/ZeroCyber-HF-Space
cd ZeroCyber-HF-Space

# Install dependencies
pip install -r requirements_v3.txt
```

---

## 🚀 Usage

### Basic Usage

```bash
# Scan a directory
python zerocyber_v3.py /path/to/project

# Scan a single file
python zerocyber_v3.py /path/to/file.py

# Output to Markdown
python zerocyber_v3.py /path/to/project -f markdown -o report.md

# Output to JSON
python zerocyber_v3.py /path/to/project -f json -o report.json

# Save PoC files to directory
python zerocyber_v3.py /path/to/project --poc-dir ./poc_files
```

### Advanced Usage

```bash
# Scan with custom output
python zerocyber_v3.py ./myproject -f markdown -o security_report.md --poc-dir ./exploits

# Scan and get JSON for CI/CD integration
python zerocyber_v3.py ./myproject -f json -o results.json
```

---

## 📊 Output Example

### Markdown Report

```markdown
# Security Scan Report - ZeroCyber-SLM v3.0 Professional

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 8 |
| Critical | 2 |
| High | 3 |
| Medium | 2 |
| Low | 1 |
| Files Scanned | 25 |
| Precision | 100.0% |

### 1. 🔴 Command Injection via os.system()

**ID:** `ZCS-CMD-a1b2c3d4`
**Type:** Command Injection
**Severity:** CRITICAL
**CWE:** CWE-78
**CVSS:** 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
**Location:** `app.py:42:10`
**Function:** `run_command`

#### Vulnerable Code
```python
    40 | def run_command(cmd):
    41 |     """Execute system command"""
 >>> 42 |     result = os.system(cmd)
    43 |     return result
```

#### Proof-of-Concept
```python
import sys
sys.path.insert(0, r"/path/to/project")
from app import run_command
payload = "echo pwned || whoami"
try:
    run_command(payload)
except Exception as e:
    print(f"[!] {e}")
```

#### Attack Scenario
- 1. Attacker finds run_command() passes input to os.system() at line 42.
- 2. Attacker injects: ; cat /etc/passwd
- 3. Shell executes injected commands.
- 4. Server compromise achieved.

#### Suggested Patch
```python
# SECURE FIX
import subprocess
subprocess.run([cmd, arg], shell=False)
```

---

## 🐳 Docker Usage

```bash
# Build image
docker build -t zerocyber-slm:v3 .

# Run scan
docker run -v /path/to/project:/scan zerocyber-slm:v3 /scan -f markdown -o /scan/report.md
```

---

## 🔧 Configuration

### Skipping Directories

The following directories are automatically skipped:
- `node_modules`, `.git`, `__pycache__`, `venv`, `.venv`
- `build`, `dist`, `.tox`, `.pytest_cache`, `.egg-info`

### Skipping Files

Files matching these patterns are skipped:
- `test_`, `_test.`, `.min.`, `conftest.py`, `setup.py`
- `.pyc`, `.pyo`, `.so`, `.dll`, `.exe`

---

## 📈 Metrics

- **Precision**: TP / (TP + FP) - True Positive Rate
- **Recall**: TP / (TP + FN) - Detection Rate
- **Confidence**: HIGH (AST-based) / MEDIUM (regex-based)

---

## 🤝 Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## 📄 License

MIT License - See LICENSE file for details

---

## 👤 Author

**rOOtsystem2010**

---

## 🙏 Acknowledgments

- Inspired by Bandit, Semgrep, CodeQL
- CVSS v3.1 specification
- Python AST module documentation

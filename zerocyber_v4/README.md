# ZeroCyber-SLM v4.0

**Advanced Static Application Security Testing (SAST) Tool with Context Awareness**

---

## 🎯 Features

### Core Capabilities
- **Context-Aware Analysis**: Distinguishes between safe and dangerous usage patterns
- **Knowledge Base Integration**: Local databases for withdrawn CVEs, version information, and dangerous patterns
- **Dependency Analysis**: Scans project dependencies for known vulnerabilities
- **Test File Filtering**: Automatically skips test files to reduce false positives
- **Multi-Format Reports**: Markdown, JSON, HTML, and huntr.com compatible formats
- **Data Flow Tracking**: Interprocedural analysis from sources to sinks

### New in v4.0
- ✅ **Withdrawn CVE Detection**: Automatically filters out CVEs marked as "not a vulnerability"
- ✅ **Version-Aware Scanning**: Checks if vulnerable versions are actually present
- ✅ **Documentation Analysis**: Checks project docs for "intended functionality" keywords
- ✅ **Dependency Vulnerability Scanning**: Separate analysis for dependency CVEs
- ✅ **Risk Scoring**: Context-aware risk assessment (0.0 to 1.0)
- ✅ **Huntr.com Integration**: Generate reports compatible with huntr.com submission format

---

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/rOOtsystem2010/ZeroCyber-HF-Space
cd ZeroCyber-HF-Space/zerocyber_v4

# Install dependencies
pip install -r requirements.txt
```

---

## 🚀 Usage

### Basic Scan

```bash
# Scan a directory
python cli.py /path/to/project

# Scan with verbose output
python cli.py /path/to/project --verbose

# Include test files
python cli.py /path/to/project --no-skip-tests
```

### Output Formats

```bash
# Markdown report (default)
python cli.py /path/to/project -f markdown -o report.md

# JSON report
python cli.py /path/to/project -f json -o report.json

# HTML report
python cli.py /path/to/project -f html -o report.html

# Huntr.com format
python cli.py /path/to/project -f huntr -o huntr_report.json
```

### Dependency Analysis

```bash
# Check dependencies only
python cli.py /path/to/project --dependencies-only
```

### Knowledge Base Management

```bash
# Update knowledge base from remote
python cli.py --update-knowledge

# Use custom knowledge base path
python cli.py /path/to/project --knowledge-path /custom/path
```

---

## 📊 Project Structure

```
zerocyber_v4/
├── knowledge_base/
│   ├── __init__.py
│   ├── knowledge_base.py      # Knowledge base manager
│   ├── withdrawn_cves.json    # Withdrawn CVE database
│   ├── cve_versions.json      # CVE version information
│   └── dangerous_patterns.json # Dangerous patterns database
├── context_analyzer.py        # Context-aware analysis
├── dependency_checker.py      # Dependency vulnerability scanner
├── scanner.py                # Core scanner
├── data_flow.py              # Data flow analysis
├── reporter.py               # Report generator
├── cli.py                    # Command-line interface
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

---

## 🔧 Configuration

### Knowledge Base Files

**withdrawn_cves.json**: CVEs marked as "not a vulnerability"
```json
{
  "CVE-2024-10096": {
    "reason": "intended functionality",
    "repository": "dask/dask",
    "fixed_version": "2024.8.2"
  }
}
```

**cve_versions.json**: Version ranges for CVEs
```json
{
  "CVE-2024-10096": {
    "affected": ["<2024.8.2"],
    "fixed": [">=2024.8.2"],
    "package": "dask",
    "severity": "MEDIUM"
  }
}
```

**dangerous_patterns.json**: Known dangerous patterns
```json
{
  "patterns": {
    "pickle.loads": {
      "severity": "CRITICAL",
      "cwe": "CWE-502",
      "default_risk": "HIGH",
      "safe_contexts": ["config.pkl", "cache.pkl"],
      "dangerous_sources": ["request.args", "request.form"]
    }
  }
}
```

---

## 📈 Metrics

The tool provides the following metrics:

- **Total Vulnerabilities**: Count of detected vulnerabilities
- **Severity Breakdown**: Critical, High, Medium, Low counts
- **Risk Score**: Context-aware risk assessment (0.0 to 1.0)
- **Files Scanned**: Number of files analyzed
- **Files Skipped**: Number of files skipped (tests, etc.)
- **Scan Duration**: Time taken for the scan
- **Dependency Vulnerabilities**: Count of vulnerable dependencies

---

## 🎓 How It Works

### 1. Context Analysis
- Identifies data sources (user input vs. internal data)
- Checks documentation for "intended functionality" keywords
- Filters test files by default
- Calculates risk score based on context

### 2. Dependency Analysis
- Parses requirements.txt, Pipfile, pyproject.toml, package.json
- Compares versions against CVE database
- Filters out withdrawn CVEs
- Checks if current version is vulnerable

### 3. Knowledge Base
- Local JSON databases for fast lookups
- Supports remote updates
- Tracks withdrawn CVEs
- Maintains version ranges

### 4. Reporting
- Multiple output formats
- Huntr.com compatible format
- Detailed vulnerability information
- Suggested fixes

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
- CVE data from NVD
- Huntr.com for vulnerability reporting format

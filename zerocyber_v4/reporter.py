"""
Reporter for ZeroCyber-SLM v6.1

Generates reports with coverage analysis, dependency vulnerability sections, CVSS scoring, and remediation advice.
"""

import json
from datetime import datetime
from typing import List, Dict, Any
from dataclasses import asdict

from scanner import Vulnerability, ScanResult
from dependency_checker import DependencyVulnerability


class Reporter:
    """Generates security reports in multiple formats"""

    def __init__(self, scan_result: ScanResult, dependency_vulns: List[DependencyVulnerability] = None):
        """
        Initialize Reporter

        Args:
            scan_result: ScanResult from scanner
            dependency_vulns: List of dependency vulnerabilities
        """
        self.scan_result = scan_result
        self.dependency_vulns = dependency_vulns or []

    def generate_markdown(self) -> str:
        """
        Generate Markdown report with coverage analysis and dependency sections

        Returns:
            Markdown formatted report
        """
        total_files = getattr(self.scan_result, 'total_files', self.scan_result.files_scanned + self.scan_result.files_skipped)
        coverage_pct = (self.scan_result.files_scanned / total_files * 100) if total_files > 0 else 0
        skip_reasons = getattr(self.scan_result, 'skip_reasons', {})

        md = f"""# Security Scan Report - ZeroCyber-SLM v6.1
## Generated: {datetime.now().isoformat()}

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | {len(self.scan_result.vulnerabilities)} |
| Critical | {sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'CRITICAL')} |
| High | {sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'HIGH')} |
| Medium | {sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'MEDIUM')} |
| Low | {sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'LOW')} |
| Total Files | {total_files} |
| Files Scanned | {self.scan_result.files_scanned} |
| Files Skipped | {self.scan_result.files_skipped} |
| Coverage | {coverage_pct:.1f}% |
| Scan Duration | {self.scan_result.scan_duration:.2f}s |

---

## Coverage Analysis

- **Total Files Found:** {total_files}
- **Files Scanned:** {self.scan_result.files_scanned}
- **Files Skipped:** {self.scan_result.files_skipped}
- **Coverage Percentage:** {coverage_pct:.1f}%

"""

        if skip_reasons:
            md += "**Skip Reasons:**\n"
            for reason, count in skip_reasons.items():
                md += f"- {reason}: {count}\n"
            md += "\n"

        if coverage_pct < 90:
            md += f"⚠️ **Warning:** Coverage is below 90%. Consider running scan with `--no-skip-tests` to include test files.\n\n"

        md += "---\n\n"

        # Source Code Vulnerabilities
        md += "## Source Code Vulnerabilities\n\n"

        if not self.scan_result.vulnerabilities:
            md += "✅ No source code vulnerabilities found.\n\n"
        else:
            for i, vuln in enumerate(self.scan_result.vulnerabilities, 1):
                md += f"""### {i}. {vuln.severity} - {vuln.title}

**ID:** `{vuln.id}` | **Type:** {vuln.vuln_type} | **CWE:** {vuln.cwe_id}
**CVSS Score:** {vuln.cvss_score:.1f} | **CVSS Vector:** `{vuln.cvss_vector or 'N/A'}`
**Confidence:** {vuln.confidence} | **Risk Score:** {vuln.risk_score:.2f}
**Location:** `{vuln.file_path}:{vuln.line_number}:{vuln.column}`
**Function:** `{vuln.function_name}` | **Class:** `{vuln.class_name}`

#### Vulnerable Code
```python
{vuln.code_context}
```

#### Taint Path
"""
                if vuln.taint_path:
                    for step in vuln.taint_path:
                        md += f"- {step}\n"
                else:
                    md += "- No taint path recorded\n"

                md += f"""
#### Context Analysis
- **Risk Score:** {vuln.risk_score:.2f}
- **Test File:** {'Yes' if vuln.is_test_file else 'No'}
- **Withdrawn:** {'Yes - ' + vuln.withdrawal_reason if vuln.is_withdrawn else 'No'}

#### Remediation
{vuln.remediation or 'Review the code and apply security best practices.'}

---

"""

        # Dependency Vulnerabilities section
        md += "## Dependency Vulnerabilities\n\n"

        if not self.dependency_vulns:
            md += "✅ No dependency vulnerabilities found.\n\n"
        else:
            for i, dep_vuln in enumerate(self.dependency_vulns, 1):
                md += f"""### {i}. {dep_vuln.severity} - {dep_vuln.cve_id}

**Package:** {dep_vuln.package}
**Current Version:** {dep_vuln.current_version}
**Fixed Version:** {dep_vuln.fixed_version or 'N/A'}
**Source File:** {dep_vuln.source_file}

**Description:** {dep_vuln.description}

---

"""

        return md

    def generate_json(self) -> str:
        """
        Generate JSON report

        Returns:
            JSON formatted report
        """
        total_files = getattr(self.scan_result, 'total_files', self.scan_result.files_scanned + self.scan_result.files_skipped)
        coverage_pct = (self.scan_result.files_scanned / total_files * 100) if total_files > 0 else 0
        skip_reasons = getattr(self.scan_result, 'skip_reasons', {})

        report = {
            "scan_metadata": {
                "generated_at": datetime.now().isoformat(),
                "tool": "ZeroCyber-SLM v6.1",
                "files_scanned": self.scan_result.files_scanned,
                "files_skipped": self.scan_result.files_skipped,
                "total_files": total_files,
                "coverage_percentage": coverage_pct,
                "skip_reasons": skip_reasons,
                "scan_duration": self.scan_result.scan_duration
            },
            "summary": {
                "total_vulnerabilities": len(self.scan_result.vulnerabilities),
                "severity_breakdown": {
                    "critical": sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'CRITICAL'),
                    "high": sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'HIGH'),
                    "medium": sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'MEDIUM'),
                    "low": sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'LOW')
                }
            },
            "vulnerabilities": [
                {
                    "id": v.id,
                    "type": v.vuln_type,
                    "severity": v.severity,
                    "title": v.title,
                    "file_path": v.file_path,
                    "line_number": v.line_number,
                    "column": v.column,
                    "function_name": v.function_name,
                    "class_name": v.class_name,
                    "vulnerable_code": v.vulnerable_code,
                    "code_context": v.code_context,
                    "cwe_id": v.cwe_id,
                    "confidence": v.confidence,
                    "risk_score": v.risk_score,
                    "is_test_file": v.is_test_file,
                    "is_withdrawn": v.is_withdrawn,
                    "withdrawal_reason": v.withdrawal_reason,
                    "taint_path": v.taint_path,
                    "cvss_score": v.cvss_score,
                    "cvss_vector": v.cvss_vector,
                    "remediation": v.remediation
                }
                for v in self.scan_result.vulnerabilities
            ],
            "dependency_vulnerabilities": [
                {
                    "cve_id": dv.cve_id,
                    "package": dv.package,
                    "current_version": dv.current_version,
                    "fixed_version": dv.fixed_version,
                    "severity": dv.severity,
                    "description": dv.description,
                    "source_file": dv.source_file,
                    "affected_versions": dv.affected_versions
                }
                for dv in self.dependency_vulns
            ]
        }

        return json.dumps(report, indent=2)

    def generate_html(self) -> str:
        """
        Generate HTML report with coverage analysis

        Returns:
            HTML formatted report
        """
        total_files = getattr(self.scan_result, 'total_files', self.scan_result.files_scanned + self.scan_result.files_skipped)
        coverage_pct = (self.scan_result.files_scanned / total_files * 100) if total_files > 0 else 0
        skip_reasons = getattr(self.scan_result, 'skip_reasons', {})

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Scan Report - ZeroCyber-SLM v6.1</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #667eea; border-bottom: 3px solid #667eea; padding-bottom: 10px; }}
        h2 {{ color: #764ba2; border-bottom: 2px solid #764ba2; padding-bottom: 8px; margin-top: 30px; }}
        h3 {{ color: #667eea; margin-top: 20px; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        th {{ background: #667eea; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border: 1px solid #ddd; }}
        .critical {{ background: #ffebee; }}
        .high {{ background: #fff3e0; }}
        .medium {{ background: #e3f2fd; }}
        .low {{ background: #e8f5e9; }}
        pre {{ background: #f5f5f5; padding: 15px; border-radius: 5px; overflow-x: auto; }}
        code {{ background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }}
        .coverage-box {{ background: #e3f2fd; padding: 15px; border-radius: 5px; margin: 15px 0; }}
        .warning {{ background: #fff3e0; padding: 10px; border-radius: 5px; margin: 10px 0; border-left: 4px solid #ff9800; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Security Scan Report - ZeroCyber-SLM v6.1</h1>
        <p><strong>Generated:</strong> {datetime.now().isoformat()}</p>

        <h2>Executive Summary</h2>
        <table>
            <tr><th>Metric</th><th>Value</th></tr>
            <tr><td>Total Vulnerabilities</td><td>{len(self.scan_result.vulnerabilities)}</td></tr>
            <tr><td>Critical</td><td>{sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'CRITICAL')}</td></tr>
            <tr><td>High</td><td>{sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'HIGH')}</td></tr>
            <tr><td>Medium</td><td>{sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'MEDIUM')}</td></tr>
            <tr><td>Low</td><td>{sum(1 for v in self.scan_result.vulnerabilities if v.severity == 'LOW')}</td></tr>
            <tr><td>Total Files</td><td>{total_files}</td></tr>
            <tr><td>Files Scanned</td><td>{self.scan_result.files_scanned}</td></tr>
            <tr><td>Files Skipped</td><td>{self.scan_result.files_skipped}</td></tr>
            <tr><td>Coverage</td><td>{coverage_pct:.1f}%</td></tr>
            <tr><td>Scan Duration</td><td>{self.scan_result.scan_duration:.2f}s</td></tr>
        </table>

        <h2>Coverage Analysis</h2>
        <div class="coverage-box">
            <p><strong>Total Files Found:</strong> {total_files}</p>
            <p><strong>Files Scanned:</strong> {self.scan_result.files_scanned}</p>
            <p><strong>Files Skipped:</strong> {self.scan_result.files_skipped}</p>
            <p><strong>Coverage Percentage:</strong> {coverage_pct:.1f}%</p>
"""

        if skip_reasons:
            html += "<p><strong>Skip Reasons:</strong></p><ul>"
            for reason, count in skip_reasons.items():
                html += f"<li>{reason}: {count}</li>"
            html += "</ul>"

        if coverage_pct < 90:
            html += f'<div class="warning">⚠️ Warning: Coverage is below 90%. Consider running scan with --no-skip-tests to include test files.</div>'

        html += "</div>"

        # Source Code Vulnerabilities
        html += "<h2>Source Code Vulnerabilities</h2>"

        if not self.scan_result.vulnerabilities:
            html += "<p>✅ No source code vulnerabilities found.</p>"
        else:
            for i, vuln in enumerate(self.scan_result.vulnerabilities, 1):
                severity_class = vuln.severity.lower()
                html += f"""
        <div class="{severity_class}">
            <h3>{i}. {vuln.severity} - {vuln.title}</h3>
            <p><strong>ID:</strong> <code>{vuln.id}</code> | <strong>Type:</strong> {vuln.vuln_type} | <strong>CWE:</strong> {vuln.cwe_id}</p>
            <p><strong>CVSS Score:</strong> {vuln.cvss_score:.1f} | <strong>CVSS Vector:</strong> <code>{vuln.cvss_vector or 'N/A'}</code></p>
            <p><strong>Confidence:</strong> {vuln.confidence} | <strong>Risk Score:</strong> {vuln.risk_score:.2f}</p>
            <p><strong>Location:</strong> <code>{vuln.file_path}:{vuln.line_number}:{vuln.column}</code></p>
            <p><strong>Function:</strong> {vuln.function_name} | <strong>Class:</strong> {vuln.class_name}</p>
            <p><strong>Test File:</strong> {'Yes' if vuln.is_test_file else 'No'} | <strong>Withdrawn:</strong> {'Yes' if vuln.is_withdrawn else 'No'}</p>

            <h4>Vulnerable Code</h4>
            <pre>{vuln.code_context}</pre>

            <h4>Taint Path</h4>
            <ul>
"""
                if vuln.taint_path:
                    for step in vuln.taint_path:
                        html += f"<li>{step}</li>"
                else:
                    html += "<li>No taint path recorded</li>"

                html += f"</ul><h4>Remediation</h4><p>{vuln.remediation or 'Review the code and apply security best practices.'}</p></div>"

        # Dependency Vulnerabilities
        html += "<h2>Dependency Vulnerabilities</h2>"

        if not self.dependency_vulns:
            html += "<p>✅ No dependency vulnerabilities found.</p>"
        else:
            for i, dep_vuln in enumerate(self.dependency_vulns, 1):
                html += f"""
        <div class="{dep_vuln.severity.lower()}">
            <h3>{i}. {dep_vuln.severity} - {dep_vuln.cve_id}</h3>
            <p><strong>Package:</strong> {dep_vuln.package}</p>
            <p><strong>Current Version:</strong> {dep_vuln.current_version}</p>
            <p><strong>Fixed Version:</strong> {dep_vuln.fixed_version or 'N/A'}</p>
            <p><strong>Source File:</strong> {dep_vuln.source_file}</p>
            <p><strong>Description:</strong> {dep_vuln.description}</p>
        </div>
"""

        html += """
    </div>
</body>
</html>
"""
        return html

    def generate_huntr_report(self, vuln: Vulnerability) -> Dict[str, Any]:
        """
        Generate huntr.com compatible report for a single vulnerability

        Args:
            vuln: Vulnerability to report

        Returns:
            Dictionary in huntr.com format
        """
        return {
            "title": vuln.title,
            "description": f"Security vulnerability detected in {vuln.file_path}",
            "severity": vuln.severity.lower(),
            "cwe_id": vuln.cwe_id,
            "affected_file": vuln.file_path,
            "affected_line": vuln.line_number,
            "vulnerable_code": vuln.vulnerable_code,
            "code_context": vuln.code_context,
            "function_name": vuln.function_name,
            "class_name": vuln.class_name,
            "steps_to_reproduce": [
                f"1. Navigate to {vuln.file_path}",
                f"2. Look at line {vuln.line_number}",
                f"3. Observe the use of dangerous pattern: {vuln.vuln_type}",
                "4. Verify the vulnerability by reviewing the code context"
            ],
            "impact": f"This vulnerability has a risk score of {vuln.risk_score:.2f} and severity {vuln.severity}",
            "suggested_fix": self._generate_suggested_fix(vuln),
            "confidence": vuln.confidence,
            "metadata": {
                "scanner": "ZeroCyber-SLM v4.0",
                "scan_date": datetime.now().isoformat(),
                "vulnerability_id": vuln.id,
                "is_test_file": vuln.is_test_file,
                "is_withdrawn": vuln.is_withdrawn
            }
        }

    def _generate_suggested_fix(self, vuln: Vulnerability) -> str:
        """Generate suggested fix for a vulnerability"""
        if "pickle" in vuln.vuln_type.lower():
            return """# Secure Alternative
import json

# Use JSON instead of pickle for safer serialization
data = json.loads(json_string)
"""
        elif "eval" in vuln.vuln_type.lower() or "exec" in vuln.vuln_type.lower():
            return """# Secure Alternative
# Avoid using eval/exec with user input
# Use ast.literal_eval for literal evaluation or specific parsers
"""
        elif "system" in vuln.vuln_type.lower() or "subprocess" in vuln.vuln_type.lower():
            return """# Secure Alternative
import subprocess

# Use subprocess with list of arguments instead of shell=True
subprocess.run([command, arg1, arg2], shell=False)

# Or validate input against allowlist
ALLOWED_COMMANDS = {"safe_command_1", "safe_command_2"}
if command not in ALLOWED_COMMANDS:
    raise ValueError("Invalid command")
"""
        else:
            return "# Review the code and apply security best practices"

    def save_report(self, content: str, filepath: str) -> bool:
        """
        Save report to file

        Args:
            content: Report content
            filepath: Path to save report

        Returns:
            True if successful
        """
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(content)
            return True
        except IOError:
            return False

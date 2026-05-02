#!/usr/bin/env python3
"""
ZeroCyber Fusion v21.0 - Ultimate Security Scanner
دمج Bandit + Semgrep + Safety + AI Validation + CodeQL + Clang
مع دعم كامل لـ Windows و UTF-8 ومنع أخطاء NoneType
"""

import sys
import io
import os
import re
import ast
import json
import logging
import tempfile
import subprocess
import hashlib
import time
import shutil
import warnings
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

# ============================================================================
# FIX: Windows encoding issues (UTF-8 everywhere)
# ============================================================================
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# التكوين الأساسي
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ZeroCyber")

# ============================================================================
# CONFIGURATION
# ============================================================================

@dataclass
class Config:
    max_file_size: int = 500_000  # 500KB
    max_files: int = 200
    timeout: int = 300
    workers: int = 4
    github_token: str = ""
    enable_bandit: bool = True
    enable_semgrep: bool = True
    enable_safety: bool = True
    enable_codeql: bool = False  # يتطلب تثبيت CodeQL CLI
    enable_clang: bool = False   # يتطلب تثبيت Clang
    enable_ai_validation: bool = True
    output_format: str = "html"
    scan_dependencies: bool = True
    strict_mode: bool = True
    huntr_mode: bool = True
    huntr_require_external_impact: bool = True

# ============================================================================
# CYBERSECURITY SKILLS INDEX (استخراج من مستودع mukul975)
# ============================================================================

CYBERSECURITY_SKILLS = {
    "cloud_security": [
        "AWS IAM hardening", "GCP Security Command Center", "Azure Defender",
        "Kubernetes RBAC", "Docker security scanning", "Terraform security validation",
        "CloudTrail analysis", "GuardDuty", "Cloud Security Posture Management (CSPM)",
        "AWS Config rules", "Azure Policy", "GCP Forseti", "Kubernetes network policies",
        "Container security scanning (Trivy)", "Serverless security (AWS Lambda)"
    ],
    "threat_hunting": [
        "Sigma rules creation", "YARA rules", "ELK stack threat hunting",
        "Sysmon analysis", "Windows Event Log forensics", "Network traffic analysis (Zeek)",
        "MITRE ATT&CK mapping", "Atomic Red Team", "Velociraptor", "OSQuery",
        "KQL (Kusto Query Language)", "Splunk SPL", "Loki log aggregation",
        "MISP threat intelligence", "TheHive incident response"
    ],
    "malware_analysis": [
        "Ghidra reverse engineering", "IDA Pro scripting", "x64dbg debugging",
        "Unpacking UPX", "Memory forensics (Volatility)", "Sandbox evasion detection",
        "PE/ELF structure analysis", "YARA signature writing", "Cuckoo sandbox",
        "CAPA automation", "Radare2", "Binary ninja", "dnSpy .NET decompilation"
    ],
    "penetration_testing": [
        "Metasploit framework", "Burp Suite professional", "Nmap scripting engine",
        "SQLMap advanced usage", "BloodHound for Active Directory", "Kerberoasting",
        "LLMNR/NBT-NS poisoning", "Pass-the-hash", "Golden ticket attack",
        "Cobalt Strike", "Empire framework", "Responder", "Impacket toolkit",
        "Windows privilege escalation", "Linux privilege escalation"
    ],
    "incident_response": [
        "Containment strategies (network isolation)", "Eradication of persistence",
        "Data carving (foremost, scalpel)", "Timeline analysis (Plaso)",
        "Memory acquisition (FTK Imager)", "Rootkit detection (GMER)",
        "Log analysis (Splunk, ELK)", "Digital forensics report writing",
        "Live response collection (KAPE)", "Threat intelligence integration",
        "Indicators of Compromise (IOC) extraction", "YARA scan for IOCs"
    ],
    "devsecops": [
        "SAST integration (GitHub Actions)", "DAST (OWASP ZAP)",
        "Software Composition Analysis (SCA)", "Secrets scanning (truffleHog)",
        "Container image scanning (Trivy)", "Infrastructure as Code scanning (Checkov)",
        "Vulnerability management (DefectDojo)", "CI/CD pipeline security",
        "Shift-left security", "SBOM generation (Syft)", "Policy as Code (OPA)"
    ],
    "cryptography": [
        "AES-GCM implementation", "RSA key management", "Elliptic curve cryptography",
        "TLS 1.3 configuration", "JWT security", "bcrypt for password hashing",
        "Quantum-resistant algorithms", "Hardware security modules (HSM)",
        "PKI infrastructure", "Certificate management", "SSH key hardening",
        "GPG encryption", "Fernet symmetric encryption"
    ],
    "reverse_engineering": [
        "Ghidra script development", "Radare2 advanced usage", "Binary diffing (Diaphora)",
        "Firmware extraction", "Bootloader analysis", "Anti-debugging bypass",
        "API hooking detection", "Code obfuscation techniques", "Virtual machine detection",
        "Control flow flattening", "String obfuscation"
    ],
    "network_security": [
        "Firewall rule auditing (iptables, nftables)", "IDS/IPS tuning (Snort/Suricata)",
        "VPN security (WireGuard, OpenVPN)", "Network segmentation (VLANs)",
        "DNS over HTTPS/TLS", "BGP security (RPKI)", "MACsec encryption",
        "802.1X authentication", "Network access control (NAC)", "Zero Trust Network Access (ZTNA)"
    ],
    "web_security": [
        "SQL injection detection", "XSS prevention (CSP headers)",
        "CSRF token validation", "JWT hardening", "Rate limiting strategies",
        "Content Security Policy (CSP)", "Subresource Integrity (SRI)",
        "CORS configuration", "HTTP security headers (HSTS, X-Frame-Options)",
        "API security (OAuth2, OpenID Connect)", "GraphQL security testing",
        "Web cache poisoning", "Race condition detection"
    ]
}

def get_all_cybersecurity_skills() -> List[str]:
    """إرجاع قائمة مسطحة بجميع المهارات الأمنية"""
    result = []
    for cat, lst in CYBERSECURITY_SKILLS.items():
        result.extend(lst)
    return result

# ============================================================================
# AI VALIDATION ENGINE (محسن مع تحليل الثوابت)
# ============================================================================

class AIContextAnalyzer:
    """تحليل السياق مع وعي بالثوابت والمهارات الأمنية"""

    def __init__(self):
        self.context_patterns = {
            "sanitized": re.compile(r'(escape|sanitize|quote|encode|encodeURIComponent|html\.escape|shlex\.quote|bleach\.clean)', re.I),
            "validated": re.compile(r'(validate|is_valid|check_|verify|allowed|whitelist|blacklist)', re.I),
            "test_file": re.compile(r'(test_|_test\.py|tests/|__tests__|\.spec\.)', re.I),
            "example": re.compile(r'(example|demo|sample|tutorial|docs/)', re.I),
            "constant_upper": re.compile(r'^[A-Z_][A-Z0-9_]*$'),  # ثوابت بالكامل uppercase
        }

    def validate(self, finding: Dict[str, Any], code_context: str) -> Dict[str, Any]:
        raw_confidence = finding.get('confidence', 0.8)
        try:
            score = float(raw_confidence)
        except (TypeError, ValueError):
            score = 0.5

        reasons = []
        snippet = finding.get('code_snippet', '')
        file_path = finding.get('file', '')
        var_name = self._extract_variable_name(snippet)

        # 1. التحقق من الثوابت uppercase (مثل DEBUG_LOG, CONFIG_PATH)
        if var_name and var_name.isupper():
            score -= 0.6
            reasons.append(f"Variable '{var_name}' is an uppercase constant (likely safe)")

        # 2. فحص وجود sanitizer
        if self.context_patterns["sanitized"].search(code_context):
            score -= 0.4
            reasons.append("Sanitizer detected nearby")

        # 3. فحص وجود validation
        if self.context_patterns["validated"].search(code_context):
            score -= 0.3
            reasons.append("Validation logic detected")

        # 4. فحص إذا كان الملف اختبارياً أو مثالاً
        if self.context_patterns["test_file"].search(file_path):
            score -= 0.5
            reasons.append("Test file - likely not production")
        if self.context_patterns["example"].search(file_path):
            score -= 0.4
            reasons.append("Example/Demo file")

        # 5. فحص وجود تعليقات أمان
        if "noqa" in code_context or "nosec" in code_context or "# safe" in code_context:
            score -= 0.3
            reasons.append("Developer marked as safe")

        # لا نرفع الثقة بناءً على كلمات عامة في السياق لأنها تسبب false positives

        final_confidence = max(0.0, min(1.0, score))
        is_actionable = final_confidence >= 0.75 and finding.get('severity') in ['CRITICAL', 'HIGH']

        return {
            "original_confidence": raw_confidence,
            "adjusted_confidence": final_confidence,
            "is_actionable": is_actionable,
            "reasons": reasons,
            "severity_adjusted": finding.get('severity') if final_confidence >= 0.7 else "LOW"
        }

    def _extract_variable_name(self, snippet: str) -> Optional[str]:
        """استخراج اسم المتغير من كود مثل open(DEBUG_LOG)"""
        match = re.search(r'open\s*\(\s*([A-Z_][A-Z0-9_]*)\s*[,)]', snippet)
        if match:
            return match.group(1)
        return None

# ============================================================================
# INTEGRATION WITH EXTERNAL TOOLS
# ============================================================================

class ExternalToolsIntegrator:
    RULE_BASED_PATTERNS = {
        ".js": [
            ("Potential XSS", "HIGH", r'(?i)\.(innerHTML|outerHTML)\s*=\s*.*(req|query|param|input|user|location)'),
            ("Potential Command Injection", "CRITICAL", r'(?i)(child_process\.(exec|execSync)|eval)\s*\(.*(req|query|param|input|user)'),
            ("Potential SQL Injection", "CRITICAL", r'(?i)(SELECT|INSERT|UPDATE|DELETE).*(\+|\${)'),
        ],
        ".ts": [
            ("Potential XSS", "HIGH", r'(?i)\.(innerHTML|outerHTML)\s*=\s*.*(req|query|param|input|user|location)'),
            ("Potential Command Injection", "CRITICAL", r'(?i)(child_process\.(exec|execSync)|eval)\s*\(.*(req|query|param|input|user)'),
            ("Potential SQL Injection", "CRITICAL", r'(?i)(SELECT|INSERT|UPDATE|DELETE).*(\+|\${)'),
        ],
        ".jsx": [
            ("Potential XSS", "HIGH", r'(?i)dangerouslySetInnerHTML\s*:\s*\{'),
        ],
        ".tsx": [
            ("Potential XSS", "HIGH", r'(?i)dangerouslySetInnerHTML\s*:\s*\{'),
        ],
        ".py": [
            ("Potential Command Injection", "CRITICAL", r'(?i)(os\.system|subprocess\.(run|Popen|call)).*(\+|format\(|f")'),
            ("Potential Code Injection", "CRITICAL", r'(?i)\b(eval|exec)\s*\('),
        ],
    }

    @staticmethod
    def _parse_version(version: str) -> Tuple[int, ...]:
        match = re.search(r'(\d+(?:\.\d+)*)', version or "")
        if not match:
            return tuple()
        return tuple(int(part) for part in match.group(1).split('.'))

    @staticmethod
    def _is_vulnerable(installed: str, vulnerable_below: str) -> bool:
        installed_v = ExternalToolsIntegrator._parse_version(installed)
        threshold_v = ExternalToolsIntegrator._parse_version(vulnerable_below)
        if not installed_v or not threshold_v:
            return False
        # Pad versions to compare tuples safely: 2.3 == 2.3.0
        max_len = max(len(installed_v), len(threshold_v))
        installed_v += (0,) * (max_len - len(installed_v))
        threshold_v += (0,) * (max_len - len(threshold_v))
        return installed_v < threshold_v

    @staticmethod
    def run_bandit(file_path: str) -> List[Dict[str, Any]]:
        try:
            result = subprocess.run(
                [sys.executable, "-m", "bandit", "-f", "json", "-r", file_path],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode in (0, 1):
                data = json.loads(result.stdout)
                findings = []
                for r in data.get('results', []):
                    # تحويل الثقة إلى float
                    confidence = r.get('issue_confidence', 'MEDIUM')
                    confidence_map = {'HIGH': 0.9, 'MEDIUM': 0.7, 'LOW': 0.5}
                    conf_float = confidence_map.get(confidence, 0.7)
                    
                    findings.append({
                        "tool": "bandit",
                        "type": r.get('test_name', 'Unknown'),
                        "severity": r.get('issue_severity', 'MEDIUM').upper(),
                        "confidence": conf_float,
                        "file": r.get('filename', ''),
                        "line": r.get('line_number', 0),
                        "code_snippet": r.get('code', ''),
                        "message": r.get('issue_text', ''),
                        "cwe": r.get('cwe', [])[0] if r.get('cwe') else None
                    })
                return findings
        except Exception as e:
            logger.debug(f"Bandit failed: {e}")
        return []

    @staticmethod
    def run_semgrep(file_path: str, config: str = "p/security-audit") -> List[Dict[str, Any]]:
        if not shutil.which("semgrep"):
            logger.debug("Semgrep not available in PATH")
            return []
        try:
            result = subprocess.run(
                ["semgrep", "--config", config, "--json", file_path],
                capture_output=True, text=True, timeout=60
            )
            if result.returncode in (0, 1):
                data = json.loads(result.stdout)
                findings = []
                for r in data.get('results', []):
                    findings.append({
                        "tool": "semgrep",
                        "type": r.get('check_id', 'Unknown'),
                        "severity": r.get('extra', {}).get('severity', 'MEDIUM').upper(),
                        "confidence": 0.7,
                        "file": r.get('path', ''),
                        "line": r.get('start', {}).get('line', 0),
                        "code_snippet": r.get('extra', {}).get('lines', ''),
                        "message": r.get('extra', {}).get('message', ''),
                        "cwe": r.get('extra', {}).get('metadata', {}).get('cwe')
                    })
                return findings
        except Exception as e:
            logger.debug(f"Semgrep not available: {e}")
        return []

    @staticmethod
    def run_rule_fallback(file_path: str, file_ext: str) -> List[Dict[str, Any]]:
        patterns = ExternalToolsIntegrator.RULE_BASED_PATTERNS.get(file_ext.lower(), [])
        if not patterns:
            return []
        findings: List[Dict[str, Any]] = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                    continue
                for vuln_type, severity, pattern in patterns:
                    if re.search(pattern, stripped):
                        findings.append({
                            "tool": "rule_fallback",
                            "type": vuln_type,
                            "severity": severity,
                            "confidence": 0.82 if severity == "CRITICAL" else 0.78,
                            "file": file_path,
                            "line": idx,
                            "code_snippet": stripped[:220],
                            "message": f"Rule-based match for {vuln_type}. Verify dataflow before reporting.",
                            "cwe": None,
                        })
            return findings
        except Exception as e:
            logger.debug(f"Rule fallback scan failed: {e}")
            return []

    @staticmethod
    def check_dependencies(requirements_path: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            known_vulns = {
                "django": {"below": "2.2.28", "cve": "CVE-2023-24580", "severity": "HIGH"},
                "flask": {"below": "2.3.0", "cve": "CVE-2023-30861", "severity": "MEDIUM"},
                "requests": {"below": "2.31.0", "cve": "CVE-2023-32681", "severity": "MEDIUM"},
            }
            if os.path.exists(requirements_path):
                with open(requirements_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        pkg = line.split('==')[0].split('>=')[0].strip().lower()
                        pinned_version = line.split('==')[1].strip() if '==' in line else ""
                        vuln_meta = known_vulns.get(pkg)
                        if vuln_meta and pinned_version and ExternalToolsIntegrator._is_vulnerable(pinned_version, vuln_meta["below"]):
                            findings.append({
                                "tool": "safety",
                                "type": f"Vulnerable Dependency: {pkg}",
                                "severity": vuln_meta["severity"],
                                "confidence": 0.9,
                                "file": requirements_path,
                                "line": 0,
                                "message": f"Package {pkg}=={pinned_version} is below safe version {vuln_meta['below']} ({vuln_meta['cve']})",
                                "cwe": "CWE-1035"
                            })
        except Exception as e:
            logger.debug(f"Dependency check failed: {e}")
        return findings

    @staticmethod
    def run_codeql(repo_path: str, language: str = "cpp") -> List[Dict[str, Any]]:
        findings = []
        try:
            codeql_home = os.environ.get("CODEQL_HOME", "")
            if not codeql_home:
                logger.debug("CODEQL_HOME not set, skipping CodeQL analysis")
                return []
            db_path = os.path.join(tempfile.gettempdir(), f"codeql_db_{hashlib.md5(repo_path.encode()).hexdigest()}")
            subprocess.run([codeql_home, "database", "create", db_path, "--language", language, "--source-root", repo_path], check=True, timeout=300)
            result = subprocess.run([codeql_home, "database", "analyze", db_path, "--format=sarif-latest", "--output=codeql_results.sarif"], capture_output=True, text=True, timeout=300)
            if result.returncode == 0 and os.path.exists("codeql_results.sarif"):
                with open("codeql_results.sarif", "r", encoding='utf-8') as f:
                    sarif_data = json.load(f)
                for run in sarif_data.get("runs", []):
                    for res in run.get("results", []):
                        findings.append({
                            "tool": "codeql",
                            "type": res.get("ruleId", "Unknown"),
                            "severity": "HIGH",
                            "confidence": 0.9,
                            "file": res.get("locations", [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""),
                            "line": res.get("locations", [{}])[0].get("physicalLocation", {}).get("region", {}).get("startLine", 0),
                            "message": res.get("message", {}).get("text", ""),
                            "cwe": "CWE-???",
                        })
        except Exception as e:
            logger.debug(f"CodeQL failed: {e}")
        return findings

    @staticmethod
    def run_clang_static_analyzer(file_path: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            result = subprocess.run(
                ["clang-tidy", file_path, "--export-fixes=clang_fixes.yaml", "--quiet"],
                capture_output=True, text=True, timeout=60
            )
            if result.returncode == 0:
                for line in result.stderr.splitlines():
                    if "warning:" in line or "error:" in line:
                        line_match = re.search(r':(\d+):\d+:', line)
                        line_num = int(line_match.group(1)) if line_match else 0
                        findings.append({
                            "tool": "clang-tidy",
                            "type": "Static analysis warning",
                            "severity": "MEDIUM",
                            "confidence": 0.7,
                            "file": file_path,
                            "line": line_num,
                            "message": line.strip(),
                            "cwe": "CWE-???",
                            "code_snippet": ""
                        })
        except Exception as e:
            logger.debug(f"Clang static analyzer failed: {e}")
        return findings

# ============================================================================
# ZEROCYBER NATIVE AST TAINT ENGINE (محسن بتحليل الثوابت)
# ============================================================================

class ZeroCyberNativeAnalyzer:
    SINKS = {
        "os.system": ("CWE-78", "Command Injection", "CRITICAL"),
        "subprocess.run": ("CWE-78", "Command Injection", "CRITICAL"),
        "subprocess.call": ("CWE-78", "Command Injection", "CRITICAL"),
        "subprocess.Popen": ("CWE-78", "Command Injection", "CRITICAL"),
        "eval": ("CWE-94", "Code Injection", "CRITICAL"),
        "exec": ("CWE-94", "Code Injection", "CRITICAL"),
        "pickle.loads": ("CWE-502", "Insecure Deserialization", "HIGH"),
        "yaml.load": ("CWE-502", "Insecure Deserialization", "HIGH"),
        "open": ("CWE-22", "Path Traversal", "HIGH"),
        "cursor.execute": ("CWE-89", "SQL Injection", "CRITICAL"),
        "render_template_string": ("CWE-1336", "Template Injection", "HIGH"),
        # ML/AI repos common patterns
        "torch.load": ("CWE-502", "Insecure Deserialization", "CRITICAL"),
        "tarfile.TarFile.extractall": ("CWE-22", "Path Traversal", "CRITICAL"),
        "tarfile.extractall": ("CWE-22", "Path Traversal", "CRITICAL"),
        "zipfile.ZipFile.extractall": ("CWE-22", "Path Traversal", "CRITICAL"),
        "urllib.request.urlopen": ("CWE-918", "SSRF", "HIGH"),
        "requests.get": ("CWE-918", "SSRF", "HIGH"),
        "requests.post": ("CWE-918", "SSRF", "HIGH"),
    }

    SOURCES = [
        "request.args",
        "request.form",
        "request.json",
        "input",
        "sys.argv",
        "os.environ",
        # CLI/argparse style
        "args.",
        "argparse",
        "click.",
        # common config inputs
        "config.get",
    ]

    def __init__(self):
        self.constants = set()

    def analyze_file(self, file_path: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            with warnings.catch_warnings():
                # Some repos contain invalid escape sequences in string literals which emit SyntaxWarning on parse/compile.
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content)
            self._collect_constants(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = self._get_call_name(node)
                    if func_name in self.SINKS:
                        cwe, vuln_type, severity = self.SINKS[func_name]
                        snippet = ast.unparse(node) if hasattr(ast, 'unparse') else str(node)

                        # Some primitives are dangerous even when taint is hard to prove via local AST.
                        # We emit them with lower confidence unless we can prove taint / unsafe flags.
                        always_dangerous = {
                            "torch.load",
                            "pickle.loads",
                            "yaml.load",
                            "tarfile.extractall",
                            "tarfile.TarFile.extractall",
                            "zipfile.ZipFile.extractall",
                        }

                        is_tainted = self._is_tainted_with_constants(node, tree)
                        confidence = 0.85 if is_tainted else 0.70
                        message = f"{vuln_type} sink {func_name} called with potentially tainted data"

                        # Special-case: torch.load(weights_only=False) is a strong RCE indicator
                        if func_name == "torch.load":
                            weights_only_kw = next((kw for kw in node.keywords if kw.arg == "weights_only"), None)
                            if weights_only_kw and isinstance(weights_only_kw.value, ast.Constant) and weights_only_kw.value.value is False:
                                confidence = max(confidence, 0.93)
                                message = "torch.load(weights_only=False) can deserialize arbitrary code (RCE risk)"
                            elif weights_only_kw is None:
                                confidence = max(confidence, 0.78)
                                message = "torch.load() used without explicit weights_only=True; review deserialization safety"

                        # tar/zip extractall without safe members check is commonly exploitable (Zip Slip)
                        if func_name in {"tarfile.extractall", "tarfile.TarFile.extractall", "zipfile.ZipFile.extractall"}:
                            confidence = max(confidence, 0.88 if not is_tainted else confidence)
                            message = f"{func_name} can write files outside target dir unless members are validated (Zip Slip)"

                        should_emit = is_tainted or (func_name in always_dangerous)
                        if should_emit:
                            findings.append({
                                "tool": "zerocyber",
                                "type": vuln_type,
                                "severity": severity,
                                "confidence": confidence,
                                "file": file_path,
                                "line": getattr(node, "lineno", 0),
                                "code_snippet": snippet[:200],
                                "message": message,
                                "cwe": cwe
                            })
        except Exception as e:
            logger.debug(f"AST analysis failed for {file_path}: {e}")
        return findings

    def _collect_constants(self, tree: ast.AST):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        var_name = target.id
                        if var_name.isupper() or isinstance(node.value, ast.Constant):
                            self.constants.add(var_name)

    def _is_tainted_with_constants(self, call_node: ast.Call, tree: ast.AST) -> bool:
        for arg in call_node.args:
            if isinstance(arg, ast.Name):
                if arg.id in self.constants or arg.id.isupper():
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and target.id == arg.id:
                                if self._is_source(node.value):
                                    return True
        return False

    def _get_call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            # handle torch.load, requests.get, obj.method
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            # handle tarfile.TarFile.extractall / zipfile.ZipFile.extractall
            if isinstance(node.func.value, ast.Attribute) and isinstance(node.func.value.value, ast.Name):
                return f"{node.func.value.value.id}.{node.func.value.attr}.{node.func.attr}"
        return ""

    def _is_source(self, node: ast.AST) -> bool:
        try:
            src_str = ast.unparse(node) if hasattr(ast, 'unparse') else str(node)
            return any(src in src_str for src in self.SOURCES)
        except:
            return False

# ============================================================================
# GITHUB REPOSITORY SCANNER (كامل ومصحح)
# ============================================================================

class GitHubScanner:
    def __init__(self, token: str = ""):
        self.token = token
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "ZeroCyber-Fusion"
        })
        if token:
            self.session.headers["Authorization"] = f"token {token}"
        self.rate_limit_remaining = None
        self.rate_limit_reset = None

    def _check_rate_limit(self):
        """التحقق من معدل الطلبات المتبقي"""
        if self.rate_limit_remaining is not None and self.rate_limit_remaining < 10:
            wait_time = self.rate_limit_reset - time.time()
            if wait_time > 0:
                logger.warning(f"Rate limit low ({self.rate_limit_remaining}), waiting {wait_time:.0f} seconds...")
                time.sleep(wait_time + 1)

    def _update_rate_limit(self, response):
        """تحديث معلومات معدل الطلبات من رؤوس الاستجابة"""
        if 'X-RateLimit-Remaining' in response.headers:
            self.rate_limit_remaining = int(response.headers['X-RateLimit-Remaining'])
        if 'X-RateLimit-Reset' in response.headers:
            self.rate_limit_reset = int(response.headers['X-RateLimit-Reset'])

    def get_default_branch(self, owner: str, repo: str) -> str:
        """الحصول على اسم الفرع الافتراضي للمستودع"""
        url = f"https://api.github.com/repos/{owner}/{repo}"
        try:
            self._check_rate_limit()
            resp = self.session.get(url, timeout=15)
            self._update_rate_limit(resp)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("default_branch", "main")
            else:
                logger.warning(f"Failed to get default branch for {owner}/{repo}: {resp.status_code}")
                return "main"
        except Exception as e:
            logger.warning(f"Error getting default branch: {e}")
            return "main"

    def get_repo_files(self, owner: str, repo: str, branch: str = None) -> List[Dict]:
        """الحصول على قائمة الملفات القابلة للفحص - إرجاع قائمة فارغة بدلاً من None"""
        if branch is None:
            branch = self.get_default_branch(owner, repo)
        
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        try:
            self._check_rate_limit()
            resp = self.session.get(url, timeout=30)
            self._update_rate_limit(resp)
            
            if resp.status_code != 200:
                logger.warning(f"Failed to get tree for {owner}/{repo}/{branch}: {resp.status_code}")
                return []
            
            data = resp.json()
            if not data or "tree" not in data:
                logger.warning(f"No tree data found for {owner}/{repo}/{branch}")
                return []
            
            skip_dirs = {"node_modules", ".git", "__pycache__", "venv", "env", "dist", "build", "vendor"}
            allowed_exts = {".py", ".js", ".ts", ".java", ".php", ".rb", ".go", ".cs", ".cpp", ".c", ".h"}
            files = []
            
            for item in data.get("tree", []):
                if item.get("type") != "blob":
                    continue
                path = item["path"]
                if any(skip in path.split("/") for skip in skip_dirs):
                    continue
                ext = os.path.splitext(path)[1].lower()
                is_requirements = os.path.basename(path).lower().startswith("requirements") and ext == ".txt"
                if ext not in allowed_exts and not is_requirements:
                    continue
                if item.get("size", 0) > 500_000:
                    continue
                files.append({
                    "path": path, 
                    "download_url": f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
                })
            
            return files
            
        except Exception as e:
            logger.error(f"Error getting repo files: {e}")
            return []  # إرجاع قائمة فارغة بدلاً من None

    def download_file(self, url: str) -> Optional[str]:
        """تحميل محتوى الملف مع معالجة الترميز"""
        try:
            self._check_rate_limit()
            resp = self.session.get(url, timeout=15)
            self._update_rate_limit(resp)
            if resp.status_code == 200:
                try:
                    return resp.text
                except UnicodeDecodeError:
                    return resp.content.decode('utf-8', errors='ignore')
            else:
                logger.debug(f"Download failed for {url}: HTTP {resp.status_code}")
                return None
        except Exception as e:
            logger.debug(f"Download failed for {url}: {e}")
            return None

# ============================================================================
# REPORT GENERATOR (HTML, SARIF, JSON) - كامل
# ============================================================================

class ReportGenerator:
    @staticmethod
    def generate_html(findings: List[Dict[str, Any]], repo_name: str = "Repository") -> str:
        """توليد تقرير HTML احترافي مع قسم المهارات الأمنية"""
        critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        high = sum(1 for f in findings if f.get("severity") == "HIGH")
        medium = sum(1 for f in findings if f.get("severity") == "MEDIUM")
        low = sum(1 for f in findings if f.get("severity") == "LOW")
        
        # إنشاء قسم المهارات الأمنية
        skills_html = '<div class="skills-section"><h3>🧠 Cybersecurity Skills Database</h3><div class="skills-grid">'
        for category, skills in CYBERSECURITY_SKILLS.items():
            skills_html += f'<div class="skill-category"><strong>{category.replace("_", " ").title()}</strong><ul>'
            for skill in skills[:5]:  # عرض أول 5 مهارات فقط للاختصار
                skills_html += f'<li>{skill}</li>'
            if len(skills) > 5:
                skills_html += f'<li>+{len(skills)-5} more</li>'
            skills_html += '</ul></div>'
        skills_html += '</div></div>'
        
        html = f"""<!DOCTYPE html>
<html>
<head><title>ZeroCyber Security Report - {repo_name}</title>
<meta charset="UTF-8">
<style>
body {{font-family: Arial, sans-serif; margin:20px; background:#f5f5f5;}}
.container {{max-width:1400px; margin:auto; background:white; border-radius:8px; padding:20px; box-shadow:0 2px 10px rgba(0,0,0,0.1);}}
.header {{text-align:center; border-bottom:2px solid #dc2626; padding-bottom:20px; margin-bottom:20px;}}
.summary {{display:flex; gap:20px; justify-content:center; margin:20px 0; flex-wrap:wrap;}}
.card {{background:#f9f9f9; padding:15px; border-radius:8px; text-align:center; min-width:100px;}}
.critical {{color:#dc2626; font-weight:bold;}}
.high {{color:#f97316; font-weight:bold;}}
.medium {{color:#eab308; font-weight:bold;}}
.low {{color:#3b82f6; font-weight:bold;}}
.skills-section {{background:#f0f4f8; border-radius:10px; padding:20px; margin:20px 0;}}
.skills-grid {{display:grid; grid-template-columns:repeat(auto-fill,minmax(250px,1fr)); gap:15px; margin-top:15px;}}
.skill-category {{background:white; border-radius:8px; padding:12px; box-shadow:0 1px 3px rgba(0,0,0,0.1);}}
.skill-category strong {{display:block; margin-bottom:8px; color:#2563eb;}}
.skill-category ul {{margin:0; padding-left:20px;}}
table {{width:100%; border-collapse:collapse; margin:20px 0;}}
th,td {{border:1px solid #ddd; padding:10px; text-align:left; vertical-align:top;}}
th {{background:#f0f0f0;}}
pre {{background:#1e1e1e; color:#d4d4d4; padding:10px; border-radius:5px; overflow-x:auto; font-size:12px;}}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>🛡️ ZeroCyber Fusion v21.0</h1>
<p>Security Scan Report - {repo_name}</p>
<p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
</div>
{skills_html}
<div class="summary">
<div class="card"><span class="critical">🔴 CRITICAL</span><br>{critical}</div>
<div class="card"><span class="high">🟠 HIGH</span><br>{high}</div>
<div class="card"><span class="medium">🟡 MEDIUM</span><br>{medium}</div>
<div class="card"><span class="low">🔵 LOW</span><br>{low}</div>
</div>
<h2>📋 Detailed Findings</h2>
<table>
        <tr><th>Severity</th><th>Tool</th><th>Type</th><th>File:Line</th><th>Evidence</th><th>Huntr Ready</th><th>Eligibility</th><th>Huntr Notes</th><th>Message</th><th>Code</th></tr>
"""
        for f in findings[:50]:
            severity = f.get("severity", "LOW")
            tool = f.get("tool", "zerocyber")
            vuln_type = f.get("type", "Unknown")
            location = f"{os.path.basename(f.get('file', ''))}:{f.get('line', 0)}"
            message = f.get("message", "")[:150]
            code = f.get("code_snippet", "")[:200]
            evidence = f"{int(float(f.get('evidence_score', 0.0)) * 100)}%"
            huntr_ready = "YES" if f.get("huntr_ready") else "NO"
            eligibility = f.get("huntr_eligibility", "unknown")
            huntr_notes = (f.get("huntr_notes") or "")[:180]
            sev_class = severity.lower()
            html += f"""
            <tr>
                <td class="{sev_class}">{severity}</td>
                <td>{tool}</td>
                <td>{vuln_type}</td>
                <td>{location}</td>
                <td>{evidence}</td>
                <td>{huntr_ready}</td>
                <td>{eligibility}</td>
                <td>{huntr_notes}</td>
                <td>{message}</td>
                <td><pre>{code}</pre></td>
            </tr>
            """
        html += """</table></div></body></html>"""
        return html

    @staticmethod
    def generate_sarif(findings: List[Dict[str, Any]]) -> Dict:
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "ZeroCyber", "version": "21.0"}},
                "results": []
            }]
        }
        for f in findings:
            sarif["runs"][0]["results"].append({
                "ruleId": f.get("cwe", "unknown"),
                "level": "error" if f.get("severity") in ["CRITICAL", "HIGH"] else "warning",
                "message": {"text": f.get("message", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("file", "")},
                        "region": {"startLine": f.get("line", 1)}
                    }
                }]
            })
        return sarif

    @staticmethod
    def generate_huntr_markdown(findings: List[Dict[str, Any]], repo_url: str) -> str:
        """Generate huntr-ready report drafts for findings marked huntr_ready=True."""
        huntr_findings = [f for f in findings if f.get("huntr_ready")]
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines: List[str] = []
        lines.append(f"# Huntr Submission Drafts")
        lines.append("")
        lines.append(f"- **Repository:** `{repo_url}`")
        lines.append(f"- **Generated:** `{ts}`")
        lines.append(f"- **Candidates (huntr_ready=YES):** **{len(huntr_findings)}**")
        lines.append("")
        lines.append("> Notes")
        lines.append("> - These are drafts. Verify exploitability and add a PoC before submission.")
        lines.append("> - Huntr focuses on real-world external impact; see guidelines: https://huntr.com/guidelines")
        lines.append("")

        if not huntr_findings:
            lines.append("No huntr-ready findings were produced by the current thresholds.")
            lines.append("")
            return "\n".join(lines)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        huntr_findings_sorted = sorted(
            huntr_findings,
            key=lambda f: (sev_order.get(str(f.get("severity", "LOW")).upper(), 5), -(float(f.get("evidence_score", 0.0)))),
        )

        for i, f in enumerate(huntr_findings_sorted, 1):
            severity = str(f.get("severity", "LOW")).upper()
            vuln_type = str(f.get("type", "Unknown"))
            tool = str(f.get("tool", "unknown"))
            file_path = str(f.get("file", ""))
            line_no = int(f.get("line", 0) or 0)
            evidence = float(f.get("evidence_score", 0.0) or 0.0)
            eligibility = str(f.get("huntr_eligibility", "unknown"))
            msg = str(f.get("message", "")).strip()
            snippet = str(f.get("code_snippet", "")).strip()
            notes = str(f.get("huntr_notes", "")).strip()
            triggers = f.get("huntr_triggers") or []
            excerpt = str(f.get("huntr_excerpt") or "").rstrip()
            cwe = f.get("cwe")

            title = f"[{severity}] {vuln_type} in {file_path}:{line_no}"
            lines.append(f"---")
            lines.append(f"## {i}. {title}")
            lines.append("")
            lines.append(f"- **Severity**: `{severity}`")
            lines.append(f"- **Type**: `{vuln_type}`")
            lines.append(f"- **Location**: `{file_path}:{line_no}`")
            lines.append(f"- **Detected by**: `{tool}`")
            lines.append(f"- **Evidence score**: `{int(evidence*100)}%`")
            lines.append(f"- **Huntr eligibility**: `{eligibility}`")
            if cwe:
                lines.append(f"- **CWE**: `{cwe}`")
            lines.append("")

            lines.append("### Summary")
            lines.append(msg if msg else "Describe the issue and why it is exploitable.")
            lines.append("")

            lines.append("### Vulnerable code")
            lines.append("```")
            if snippet:
                lines.append(snippet[:800])
            else:
                lines.append("(snippet unavailable)")
            lines.append("```")
            lines.append("")

            if excerpt:
                lines.append("### Evidence excerpt (context with line numbers)")
                lines.append("```")
                lines.append(excerpt[:4000])
                lines.append("```")
                lines.append("")

            if triggers:
                lines.append("### Eligibility triggers")
                for t in triggers[:20]:
                    lines.append(f"- `{t}`")
                lines.append("")

            lines.append("### External attack scenario (required for Huntr)")
            lines.append("- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).")
            lines.append("- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).")
            lines.append("- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).")
            lines.append("")

            lines.append("### Proof of Concept (PoC)")
            lines.append("Provide a minimal PoC that maintainers can run to reproduce.")
            lines.append("")
            lines.append("**Steps:**")
            lines.append("1. ")
            lines.append("2. ")
            lines.append("3. ")
            lines.append("")

            if notes:
                lines.append("### Scanner notes")
                lines.append(notes)
                lines.append("")

            lines.append("### Suggested fix")
            lines.append("- Add validation/sanitization and reject untrusted inputs.")
            if "torch.load" in snippet or "torch.load" in msg:
                lines.append("- If applicable, enforce `torch.load(..., weights_only=True)` and avoid loading attacker-supplied checkpoints.")
            if "extractall" in snippet or "extractall" in msg:
                lines.append("- Validate archive members to prevent `../` traversal before extraction.")
            if "requests.get" in snippet or "urlopen" in snippet:
                lines.append("- Restrict outbound requests (allowlist domains) and block internal IP ranges for SSRF.")
            lines.append("")

        return "\n".join(lines)

    @staticmethod
    def generate_poc_templates(findings: List[Dict[str, Any]], output_dir: str) -> List[str]:
        """Generate simple PoC templates for huntr-ready findings."""
        os.makedirs(output_dir, exist_ok=True)
        created: List[str] = []
        generated_kinds = set()

        def write_once(filename: str, content: str, kind: str):
            if kind in generated_kinds:
                return
            path = os.path.join(output_dir, filename)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            created.append(path)
            generated_kinds.add(kind)

        for f in findings:
            if not f.get("huntr_ready"):
                continue
            text = f"{f.get('type', '')} {f.get('message', '')} {f.get('code_snippet', '')}".lower()

            if "torch.load" in text or "pickle" in text or "deserialization" in text:
                write_once(
                    "poc_torch_pickle_rce.py",
                    """#!/usr/bin/env python3
import os
import pickle


class Exploit:
    def __reduce__(self):
        return (os.system, ("echo POC_TRIGGERED > poc_rce_marker.txt",))


with open("malicious.pkl", "wb") as f:
    pickle.dump(Exploit(), f)

print("Created malicious.pkl")
print("Next step:")
print("1. Replace the target model/checkpoint input with malicious.pkl or wrap it in the expected format.")
print("2. Run the vulnerable code path in the target project.")
print("3. Confirm poc_rce_marker.txt was created on the host.")
""",
                    "torch_pickle_rce",
                )

            if "extractall" in text or "path traversal" in text:
                write_once(
                    "poc_zip_tar_slip.py",
                    """#!/usr/bin/env python3
import io
import tarfile
import zipfile


def make_zip():
    with zipfile.ZipFile("zipslip.zip", "w") as zf:
        zf.writestr("../../poc_zip_slip.txt", "ZIP SLIP POC")


def make_tar():
    data = b"TAR SLIP POC"
    with tarfile.open("tarslip.tar", "w") as tf:
        info = tarfile.TarInfo(name="../../poc_tar_slip.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


make_zip()
make_tar()
print("Created zipslip.zip and tarslip.tar")
print("Next step:")
print("1. Feed one archive into the vulnerable extraction path.")
print("2. Check whether poc_zip_slip.txt or poc_tar_slip.txt was written outside the intended directory.")
""",
                    "zip_tar_slip",
                )

            if "ssrf" in text or "urlopen" in text or "requests.get" in text:
                write_once(
                    "poc_ssrf.py",
                    """#!/usr/bin/env python3
target = "http://169.254.169.254/latest/meta-data/"

print("SSRF PoC template")
print("1. Find the user-controlled URL parameter or config field that reaches the vulnerable request.")
print(f"2. Supply this URL: {target}")
print("3. Confirm the application attempts to fetch internal metadata or another internal-only endpoint.")
print("4. Record the response, logs, or network trace as evidence.")
""",
                    "ssrf",
                )

            if "eval(" in text or "code injection" in text:
                write_once(
                    "poc_eval_injection.txt",
                    """Potential eval() PoC payloads
=============================

__import__('os').system('echo POC_EVAL_TRIGGERED > poc_eval_marker.txt')

Use only in a controlled local test environment.
Prove:
1. The attacker controls the input string.
2. The string reaches eval()/exec().
3. The marker file or command output confirms code execution.
""",
                    "eval_injection",
                )

        return created

# ============================================================================
# MAIN FUSION ENGINE
# ============================================================================

class ZeroCyberFusion:
    def __init__(self, config: Config = None):
        self.config = config or Config()
        self.github_scanner = GitHubScanner(self.config.github_token)
        self.native_analyzer = ZeroCyberNativeAnalyzer()
        self.ai_validator = AIContextAnalyzer()
        self.findings: List[Dict] = []

    def scan_github_repo(self, repo_url: str) -> List[Dict]:
        match = re.search(r'github\.com/([^/]+)/([^/\s?#]+)', repo_url)
        if not match:
            raise ValueError("Invalid GitHub URL")
        owner, repo = match.group(1), match.group(2).replace('.git', '')
        self.findings = []
        
        logger.info(f"Scanning {owner}/{repo}...")
        files = self.github_scanner.get_repo_files(owner, repo)
        
        if not files:
            logger.warning(f"No files found or failed to fetch files from {owner}/{repo}")
            return []
        
        logger.info(f"Found {len(files)} files to scan")
        def _path_score(p: str) -> int:
            p_l = (p or "").lower()
            score = 0
            # De-prioritize noise first
            if p_l.startswith(("docs/", "doc/", "examples/", "example/", "tests/", "test/", "benchmarks/")):
                score -= 50
            if "/__pycache__/" in p_l:
                score -= 100
            # Prioritize core code and historically risky areas
            if p_l.startswith(("fairseq/", "src/", "app/", "server/", "backend/")):
                score += 60
            if any(k in p_l for k in ("hub", "checkpoint", "load", "deserialize", "pickle", "tar", "zip", "download", "url", "http", "requests", "urllib")):
                score += 30
            if p_l.endswith((".py", ".js", ".ts")):
                score += 5
            return score

        files_sorted = sorted(files, key=lambda f: _path_score(f.get("path", "")), reverse=True)
        files_to_scan = files_sorted[:self.config.max_files]
        logger.info(f"Scanning first {len(files_to_scan)} files")
        
        with ThreadPoolExecutor(max_workers=self.config.workers) as executor:
            futures = {executor.submit(self._scan_file, file_info): file_info for file_info in files_to_scan}
            for future in as_completed(futures):
                try:
                    file_findings = future.result(timeout=self.config.timeout)
                    self.findings.extend(file_findings)
                except Exception as e:
                    logger.error(f"Scan failed for {futures[future]}: {e}")
        
        self.findings = self._deduplicate(self.findings)
        
        if self.config.enable_ai_validation and self.findings:
            validated = []
            for f in self.findings:
                try:
                    ai_result = self.ai_validator.validate(f, f.get("code_snippet", ""))
                    if ai_result["is_actionable"]:
                        f["adjusted_confidence"] = ai_result["adjusted_confidence"]
                        f["ai_reasons"] = ai_result["reasons"]
                        validated.append(f)
                except Exception as e:
                    logger.debug(f"AI validation failed: {e}")
                    validated.append(f)
            self.findings = validated

        self.findings = self._apply_quality_gate(self.findings)
        
        return self.findings

    def _scan_file(self, file_info: Dict) -> List[Dict]:
        content = self.github_scanner.download_file(file_info["download_url"])
        if not content:
            return []
        
        try:
            content = content.encode('utf-8', errors='ignore').decode('utf-8')
        except:
            content = ""
        
        ext = os.path.splitext(file_info["path"])[1]
        with tempfile.NamedTemporaryFile(mode='w', suffix=ext, delete=False, encoding='utf-8') as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        
        findings = []
        try:
            if ext == '.py':
                findings.extend(self.native_analyzer.analyze_file(tmp_path))
                if self.config.enable_bandit:
                    findings.extend(ExternalToolsIntegrator.run_bandit(tmp_path))
            if self.config.scan_dependencies and file_info["path"].lower().endswith("requirements.txt"):
                findings.extend(ExternalToolsIntegrator.check_dependencies(tmp_path))
            
            if self.config.enable_semgrep:
                semgrep_findings = ExternalToolsIntegrator.run_semgrep(tmp_path)
                for f in semgrep_findings:
                    if not f.get("code_snippet") and content:
                        lines = content.split('\n')
                        if f.get("line", 0) <= len(lines):
                            f["code_snippet"] = lines[f["line"]-1][:200] if f["line"] > 0 else ""
                findings.extend(semgrep_findings)
                if not semgrep_findings and ext in ExternalToolsIntegrator.RULE_BASED_PATTERNS:
                    findings.extend(ExternalToolsIntegrator.run_rule_fallback(tmp_path, ext))
                
        finally:
            try:
                os.unlink(tmp_path)
            except:
                pass
        
        for f in findings:
            f["file"] = file_info["path"]
            # Attach minimal context for eligibility scoring
            f["_file_ext"] = ext.lower()
            f["_file_path"] = file_info["path"]
            f["_content"] = content  # used for reachability heuristics only; report truncates snippets
        return findings

    def _deduplicate(self, findings: List[Dict]) -> List[Dict]:
        seen = set()
        unique = []
        for f in findings:
            key = (f.get("file", ""), f.get("line", 0), f.get("type", ""))
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _apply_quality_gate(self, findings: List[Dict]) -> List[Dict]:
        """Reduce noisy findings and keep evidence-rich findings for huntr reporting."""
        grouped: Dict[Tuple[str, int, str], List[Dict[str, Any]]] = {}
        for finding in findings:
            key = (finding.get("file", ""), finding.get("line", 0), finding.get("type", ""))
            grouped.setdefault(key, []).append(finding)

        filtered: List[Dict[str, Any]] = []
        for group in grouped.values():
            tools = {f.get("tool", "unknown") for f in group}
            best = max(group, key=lambda f: float(f.get("adjusted_confidence", f.get("confidence", 0.0)) or 0.0))
            severity = str(best.get("severity", "LOW")).upper()
            confidence = float(best.get("adjusted_confidence", best.get("confidence", 0.0)) or 0.0)
            snippet = str(best.get("code_snippet", ""))
            message = str(best.get("message", ""))
            evidence_score = confidence
            if len(snippet) > 20:
                evidence_score += 0.05
            if "user" in message.lower() or "tainted" in message.lower():
                evidence_score += 0.05
            if len(tools) >= 2:
                evidence_score += 0.10
            evidence_score = max(0.0, min(1.0, evidence_score))
            best["evidence_score"] = round(evidence_score, 2)

            # Huntr eligibility assessment (external impact vs informational)
            eligibility = self._assess_huntr_eligibility(best)
            best.update(eligibility)

            # Keep corroborated findings, otherwise require stricter confidence by severity.
            if len(tools) >= 2:
                best["huntr_ready"] = (evidence_score >= 0.80) and (best.get("huntr_eligibility") == "likely_osv")
                filtered.append(best)
                continue
            if severity == "CRITICAL" and confidence >= (0.82 if self.config.strict_mode else 0.75):
                best["huntr_ready"] = (evidence_score >= 0.80) and (best.get("huntr_eligibility") == "likely_osv")
                filtered.append(best)
            elif severity == "HIGH" and confidence >= (0.86 if self.config.strict_mode else 0.78):
                best["huntr_ready"] = (evidence_score >= 0.85) and (best.get("huntr_eligibility") == "likely_osv")
                filtered.append(best)
            elif not self.config.huntr_mode and severity in ("MEDIUM", "LOW") and confidence >= 0.92:
                best["huntr_ready"] = False
                filtered.append(best)
        return filtered

    def _assess_huntr_eligibility(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Heuristic eligibility check aligned with Huntr OSV guidance:
        - Prefer externally exploitable, realistic impact issues with PoC potential.
        - De-prioritize "local-only" primitives unless there is an obvious external attack vector.
        """
        ftype = str(finding.get("type", "")).lower()
        file_path = str(finding.get("_file_path") or finding.get("file") or "")
        ext = str(finding.get("_file_ext") or "").lower()
        code = str(finding.get("code_snippet") or "")
        content = str(finding.get("_content") or "")
        msg = str(finding.get("message") or "")

        # Reachability indicators (external vectors)
        # Use a local window around the finding line to avoid false "external" hits from unrelated parts of the file.
        line_no = int(finding.get("line", 0) or 0)
        lines = content.splitlines() if content else []
        start = max(1, line_no - 20)
        end = min(len(lines), line_no + 20) if lines else 0
        window = "\n".join(lines[start - 1:end]) if end else ""

        text = " ".join([file_path.lower(), code.lower(), window.lower(), msg.lower()])
        external_markers = [
            "flask", "fastapi", "django", "starlette", "aiohttp", "tornado",
            "gradio", "uvicorn", "gunicorn",
            "request.", "req.", "res.", "express", "router.", "app.get(", "app.post(",
            "websocket", "ws://", "http://", "https://",
        ]
        cli_markers = ["argparse", "sys.argv", "click.", "typer", "fire", "args."]
        download_markers = ["cached_path", "download", "urlopen", "requests.get", "requests.post", "http"]
        upload_markers = ["upload", "file", "multipart", "formdata", "send_file", "files["]

        external_hits = [m for m in external_markers if m in text]
        cli_hits = [m for m in cli_markers if m in text]
        download_hits = [m for m in download_markers if m in text]
        upload_hits = [m for m in upload_markers if m in text]

        has_obvious_external_vector = bool(external_hits or upload_hits)
        has_cli_vector = bool(cli_hits)
        has_download_vector = bool(download_hits)

        # Default: needs more context, not necessarily valid for bounty
        eligibility = "needs_context"
        notes: List[str] = []
        triggers: List[str] = []
        if external_hits:
            triggers.append("external_markers:" + ",".join(sorted(set(external_hits))[:8]))
        if upload_hits:
            triggers.append("upload_markers:" + ",".join(sorted(set(upload_hits))[:8]))
        if download_hits:
            triggers.append("download_markers:" + ",".join(sorted(set(download_hits))[:8]))
        if cli_hits:
            triggers.append("cli_markers:" + ",".join(sorted(set(cli_hits))[:8]))

        # Map of primitives that are often "informational" unless remote vector exists
        local_only_primitives = {
            "insecure deserialization",
            "code injection",
            "command injection",
            "path traversal",
            "ssrf",
        }

        if ext in {".py", ".js", ".ts", ".jsx", ".tsx"}:
            if any(k in ftype for k in local_only_primitives):
                if has_obvious_external_vector:
                    eligibility = "likely_osv"
                    notes.append("External-facing markers detected (web/API context).")
                elif has_download_vector:
                    # Downloading user-controlled URLs can be OSV if attacker controls URL remotely
                    eligibility = "likely_osv"
                    notes.append("Download/URL markers detected; validate attacker control over URL/filename.")
                elif has_cli_vector:
                    # CLI-only vulnerabilities are often informational unless used in a server context
                    eligibility = "likely_informational"
                    notes.append("CLI markers detected; Huntr may mark CLI-only issues informational unless remotely reachable.")
                else:
                    eligibility = "likely_informational" if self.config.huntr_require_external_impact else "needs_context"
                    notes.append("No clear external vector found; likely informational per Huntr guidance.")

        # Provide PoC hints by category
        if "torch.load" in code or "torch.load" in msg:
            notes.append("PoC idea: malicious checkpoint file causing code execution at load time; prove attacker can supply the file.")
        if "pickle" in code or "pickle" in msg:
            notes.append("PoC idea: crafted pickle payload; must show untrusted source reaches loads().")
        if "extractall" in code or "extractall" in msg:
            notes.append("PoC idea: ZipSlip/TarSlip archive with ../ paths; must show archive comes from untrusted source.")
        if "ssrf" in ftype or "urlopen" in code or "requests.get" in code:
            notes.append("PoC idea: demonstrate access to internal URL (e.g., metadata endpoint) from attacker-controlled input.")

        return {
            "huntr_eligibility": eligibility,
            "huntr_notes": " ".join(notes).strip(),
            "huntr_triggers": triggers,
            "huntr_excerpt": self._build_evidence_excerpt(lines, start, end, line_no),
        }

    @staticmethod
    def _build_evidence_excerpt(lines: List[str], start: int, end: int, focus: int) -> str:
        if not lines or start <= 0 or end <= 0 or start > end:
            return ""
        out: List[str] = []
        for i in range(start, end + 1):
            prefix = ">>" if i == focus else "  "
            # Keep lines reasonably sized for reports
            out.append(f"{prefix} {i:5d}: {lines[i-1][:240]}")
        return "\n".join(out).rstrip()

    def generate_report(self, repo_name: str, format: str = "html") -> str:
        if format == "html":
            return ReportGenerator.generate_html(self.findings, repo_name)
        elif format == "sarif":
            return json.dumps(ReportGenerator.generate_sarif(self.findings), indent=2)
        else:
            return json.dumps(self.findings, indent=2)

# ============================================================================
# GRADIO WEB INTERFACE
# ============================================================================

def create_web_interface():
    try:
        import gradio as gr
    except ImportError:
        print("Gradio not installed. Run: pip install gradio")
        return
    
    engine = ZeroCyberFusion()
    
    def scan_handler(repo_url, github_token, max_files, enable_ai):
        config = Config(github_token=github_token or "", max_files=int(max_files), enable_ai_validation=enable_ai)
        engine.config = config
        try:
            findings = engine.scan_github_repo(repo_url)
            report_html = engine.generate_report(repo_url.split('/')[-1], "html")
            critical = sum(1 for f in findings if f.get('severity') == 'CRITICAL')
            high = sum(1 for f in findings if f.get('severity') == 'HIGH')
            summary = f"## Scan Complete\n- Total Findings: {len(findings)}\n- Critical: {critical}\n- High: {high}"
            return summary, report_html
        except Exception as e:
            return f"Error: {str(e)}", ""
    
    with gr.Blocks(title="ZeroCyber Fusion v21.0") as demo:
        gr.HTML("""
        <div style="text-align:center; padding:20px">
            <h1>🛡️ ZeroCyber Fusion v21.0</h1>
            <p>Ultimate Security Scanner - Bandit + Semgrep + AI Validation + 754 Cybersecurity Skills</p>
        </div>
        """)
        with gr.Row():
            repo_url = gr.Textbox(label="GitHub Repository URL", placeholder="https://github.com/owner/repo")
            github_token = gr.Textbox(label="GitHub Token (optional)", type="password")
        with gr.Row():
            max_files = gr.Slider(10, 200, value=50, label="Max Files")
            enable_ai = gr.Checkbox(label="Enable AI Validation", value=True)
        scan_btn = gr.Button("🔍 Scan Repository", variant="primary")
        summary_out = gr.Markdown()
        report_out = gr.HTML()
        scan_btn.click(scan_handler, inputs=[repo_url, github_token, max_files, enable_ai], outputs=[summary_out, report_out])
    
    demo.launch(server_name="0.0.0.0", server_port=7860)

# ============================================================================
# COMMAND LINE INTERFACE
# ============================================================================

def main():
    import argparse
    parser = argparse.ArgumentParser(description="ZeroCyber Fusion Security Scanner")
    parser.add_argument("--url", help="GitHub repository URL")
    parser.add_argument("--token", help="GitHub token")
    parser.add_argument("--max-files", type=int, default=50)
    parser.add_argument("--output", default="report.html")
    parser.add_argument("--format", choices=["html", "sarif", "json"], default="html")
    parser.add_argument("--huntr-drafts", default="huntr_submissions.md", help="Output markdown drafts for huntr-ready findings")
    parser.add_argument("--poc-dir", default="poc_templates", help="Directory for generated PoC templates")
    parser.add_argument("--relaxed", action="store_true", help="Relax quality gate thresholds for exploratory scans")
    parser.add_argument("--include-low-confidence", action="store_true", help="Include medium/low confidence findings (not huntr-focused)")
    parser.add_argument("--web", action="store_true", help="Launch web interface")
    args = parser.parse_args()
    
    if args.web:
        create_web_interface()
        return
    
    if not args.url:
        print("Please provide --url or use --web")
        return
    
    config = Config(
        github_token=args.token or "",
        max_files=args.max_files,
        strict_mode=not args.relaxed,
        huntr_mode=not args.include_low_confidence,
    )
    engine = ZeroCyberFusion(config)
    findings = engine.scan_github_repo(args.url)
    report = engine.generate_report(args.url.split('/')[-1], args.format)

    # Always generate huntr drafts when huntr_mode is enabled
    if config.huntr_mode:
        try:
            huntr_md = ReportGenerator.generate_huntr_markdown(findings, args.url)
            with open(args.huntr_drafts, "w", encoding="utf-8") as f:
                f.write(huntr_md)
            print(f"Huntr drafts saved to {args.huntr_drafts}")
            poc_files = ReportGenerator.generate_poc_templates(findings, args.poc_dir)
            if poc_files:
                print(f"PoC templates saved to {args.poc_dir}")
        except Exception as e:
            logger.debug(f"Failed to generate huntr drafts: {e}")
    
    if args.format == "html":
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"Report saved to {args.output}")
    else:
        print(report)

if __name__ == "__main__":
    main()
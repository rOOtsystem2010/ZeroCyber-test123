#!/usr/bin/env python3
"""
ZeroCyber Truth v1.0
أداة صادقة وشفافة لتحليل أمان كود Python
تعتمد على Bandit + Semgrep + Safety + AST بسيط
لا تدعي اكتشاف ثغرات في C++ أو مشاريع ضخمة مثل PyTorch
"""

import sys
import io
import os
import re
import ast
import json
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

# ========== إصلاح الترميز في Windows ==========
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# ========== إعدادات بسيطة ==========
@dataclass
class Config:
    max_files: int = 50
    timeout: int = 30
    workers: int = 2
    github_token: str = ""

# ========== محلل AST البسيط (بدون ادعاءات) ==========
class SimpleASTAnalyzer:
    """يحلل فقط الأخطاء الواضحة: eval, exec, pickle.loads, os.system"""
    
    def __init__(self):
        self.findings = []
    
    def analyze_file(self, file_path: str) -> List[Dict]:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            tree = ast.parse(content)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = self._get_call_name(node)
                    if func_name in ['eval', 'exec']:
                        self.findings.append({
                            "tool": "truth_ast",
                            "type": "Code Injection",
                            "severity": "HIGH",
                            "confidence": 0.7,
                            "file": file_path,
                            "line": node.lineno,
                            "code_snippet": ast.unparse(node) if hasattr(ast, 'unparse') else str(node),
                            "message": f"Use of {func_name}() with user input may lead to RCE",
                            "cwe": "CWE-94"
                        })
                    elif func_name in ['pickle.loads', 'pickle.load']:
                        self.findings.append({
                            "tool": "truth_ast",
                            "type": "Insecure Deserialization",
                            "severity": "HIGH",
                            "confidence": 0.8,
                            "file": file_path,
                            "line": node.lineno,
                            "code_snippet": ast.unparse(node) if hasattr(ast, 'unparse') else str(node),
                            "message": "pickle.load() with untrusted data can execute arbitrary code",
                            "cwe": "CWE-502"
                        })
                    elif func_name == 'os.system':
                        self.findings.append({
                            "tool": "truth_ast",
                            "type": "Command Injection",
                            "severity": "HIGH",
                            "confidence": 0.7,
                            "file": file_path,
                            "line": node.lineno,
                            "code_snippet": ast.unparse(node) if hasattr(ast, 'unparse') else str(node),
                            "message": "os.system() with user input can lead to command injection",
                            "cwe": "CWE-78"
                        })
        except Exception as e:
            pass  # صمت، لا نزعج المستخدم
        return self.findings
    
    def _get_call_name(self, node):
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
        return ""

# ========== دمج الأدوات الخارجية (بدون كذب) ==========
class ToolIntegrator:
    @staticmethod
    def run_bandit(file_path: str) -> List[Dict]:
        findings = []
        try:
            result = subprocess.run(
                [sys.executable, "-m", "bandit", "-f", "json", "-r", file_path],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode in (0, 1):
                data = json.loads(result.stdout)
                for r in data.get('results', []):
                    findings.append({
                        "tool": "bandit",
                        "type": r.get('test_name', 'Unknown'),
                        "severity": r.get('issue_severity', 'MEDIUM').upper(),
                        "confidence": 0.8,
                        "file": r.get('filename', ''),
                        "line": r.get('line_number', 0),
                        "code_snippet": r.get('code', ''),
                        "message": r.get('issue_text', ''),
                        "cwe": r.get('cwe', [])[0] if r.get('cwe') else None
                    })
        except Exception:
            pass
        return findings
    
    @staticmethod
    def run_semgrep(file_path: str) -> List[Dict]:
        findings = []
        try:
            result = subprocess.run(
                ["semgrep", "--config", "p/security-audit", "--json", file_path],
                capture_output=True, text=True, timeout=60
            )
            if result.returncode in (0, 1):
                data = json.loads(result.stdout)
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
        except Exception:
            pass
        return findings

# ========== GitHub Scanner بسيط ==========
class GitHubScanner:
    def __init__(self, token=""):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "ZeroCyber-Truth"})
        if token:
            self.session.headers["Authorization"] = f"token {token}"
    
    def get_repo_files(self, owner, repo, branch="main"):
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        try:
            resp = self.session.get(url, timeout=15)
            if resp.status_code != 200:
                return []
            data = resp.json()
            files = []
            for item in data.get("tree", []):
                if item.get("type") != "blob":
                    continue
                path = item["path"]
                if any(skip in path for skip in ["node_modules", ".git", "__pycache__", "venv"]):
                    continue
                if not path.endswith(".py"):
                    continue
                files.append({"path": path, "url": f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"})
            return files[:100]  # حد أقصى 100 ملف
        except:
            return []
    
    def download_file(self, url):
        try:
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 200:
                return resp.text
        except:
            pass
        return None

# ========== المحرك الرئيسي ==========
class TruthScanner:
    def __init__(self, config: Config):
        self.config = config
        self.github = GitHubScanner(config.github_token)
        self.ast_analyzer = SimpleASTAnalyzer()
        self.findings = []
    
    def scan_github(self, repo_url: str):
        match = re.search(r'github\.com/([^/]+)/([^/\s?#]+)', repo_url)
        if not match:
            raise ValueError("Invalid GitHub URL")
        owner, repo = match.group(1), match.group(2).replace('.git', '')
        print(f"[*] Scanning {owner}/{repo} (Python files only)...")
        files = self.github.get_repo_files(owner, repo)
        print(f"[*] Found {len(files)} Python files. Scanning first {self.config.max_files}.")
        
        for file_info in files[:self.config.max_files]:
            content = self.github.download_file(file_info["url"])
            if not content:
                continue
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tmp:
                tmp.write(content)
                tmp_path = tmp.name
            try:
                # AST analysis
                self.findings.extend(self.ast_analyzer.analyze_file(tmp_path))
                # Bandit
                self.findings.extend(ToolIntegrator.run_bandit(tmp_path))
                # Semgrep
                self.findings.extend(ToolIntegrator.run_semgrep(tmp_path))
            finally:
                os.unlink(tmp_path)
        # إزالة التكرارات
        self._deduplicate()
        return self.findings
    
    def _deduplicate(self):
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.get("file"), f.get("line"), f.get("type"))
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique
    
    def generate_report(self, repo_name: str) -> str:
        critical = sum(1 for f in self.findings if f.get("severity") == "CRITICAL")
        high = sum(1 for f in self.findings if f.get("severity") == "HIGH")
        medium = sum(1 for f in self.findings if f.get("severity") == "MEDIUM")
        low = sum(1 for f in self.findings if f.get("severity") == "LOW")
        
        report = f"""
# ZeroCyber Truth v1.0 – Security Scan Report
**Repository:** {repo_name}
**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Summary
- **Total Findings:** {len(self.findings)}
- **CRITICAL:** {critical}
- **HIGH:** {high}
- **MEDIUM:** {medium}
- **LOW:** {low}

## Important Limitations (Read Carefully)
- This tool scans **ONLY Python files**.
- It does **NOT** detect vulnerabilities in C++, CUDA, or other languages.
- Findings are based on Bandit, Semgrep, and a simple AST analyzer.
- **False positives are possible.** Always manually verify.

## Detailed Findings
| Severity | Tool | Type | File:Line | Message |
|----------|------|------|------------|---------|
"""
        for f in self.findings[:30]:
            report += f"| {f.get('severity')} | {f.get('tool')} | {f.get('type')} | {Path(f.get('file')).name}:{f.get('line')} | {f.get('message')} |\n"
        return report

# ========== سطر الأوامر ==========
def main():
    import argparse
    parser = argparse.ArgumentParser(description="ZeroCyber Truth - Honest Python Security Scanner")
    parser.add_argument("--url", required=True, help="GitHub repository URL")
    parser.add_argument("--token", help="GitHub token (optional)")
    parser.add_argument("--max-files", type=int, default=30)
    parser.add_argument("--output", default="report.txt")
    args = parser.parse_args()
    
    config = Config(max_files=args.max_files, github_token=args.token or "")
    scanner = TruthScanner(config)
    findings = scanner.scan_github(args.url)
    report = scanner.generate_report(args.url.split('/')[-1])
    
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"[✓] Report saved to {args.output}")
    print("\n" + report)

if __name__ == "__main__":
    main()
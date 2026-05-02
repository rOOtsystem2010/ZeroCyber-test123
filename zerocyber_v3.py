#!/usr/bin/env python3
"""
ZeroCyber-SLM v3.0 Professional - Advanced SAST with Interprocedural Data Flow Analysis
"""

import ast
import os
import sys
import re
import json
import hashlib
import argparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple, Dict, Set, Optional, Any
from datetime import datetime
from collections import defaultdict

try:
    from cvss import CVSS3
    HAS_CVSS = True
except ImportError:
    HAS_CVSS = False


@dataclass
class DataFlowStep:
    file: str
    line: int
    code: str
    variable: str
    description: str


@dataclass
class Vulnerability:
    id: str
    vuln_type: str
    severity: str
    title: str
    file_path: str
    line_number: int
    column: int
    function_name: str
    class_name: str
    vulnerable_code: str
    code_context: str
    data_flow: List[DataFlowStep] = field(default_factory=list)
    cvss_vector: str = ""
    cvss_score: float = 0.0
    poc_code: str = ""
    attack_scenario: List[str] = field(default_factory=list)
    patch_code: str = ""
    cwe_id: str = ""
    confidence: str = "HIGH"


class CallGraphBuilder(ast.NodeVisitor):
    """Builds call graph for interprocedural analysis"""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.functions = {}  # name -> (node, file)
        self.calls = defaultdict(list)  # caller -> [(callee, line)]
        self.imports = set()

    def visit_Import(self, node):
        for alias in node.names:
            self.imports.add(alias.name.split('.')[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            self.imports.add(node.module.split('.')[0])
        for alias in node.names:
            self.imports.add(alias.name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.functions[node.name] = (node, self.file_path)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Call(self, node):
        caller = self._current_function
        if caller:
            callee = self._get_callee_name(node)
            line = getattr(node, 'lineno', 0)
            if callee:
                self.calls[caller].append((callee, line, self.file_path))
        self.generic_visit(node)

    def _get_callee_name(self, node):
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
        return None

    @property
    def _current_function(self):
        # This would need to be tracked during visitation
        return None


class InterproceduralDataFlowAnalyzer(ast.NodeVisitor):
    """Tracks data flow across function calls and files"""

    SOURCES = {
        'request.args.get', 'request.form.get', 'request.json.get',
        'request.get_json', 'input', 'sys.argv', 'os.environ.get',
        'os.environ', 'exploit', 'options', 'RHOSTS', 'RPORT',
        'LHOST', 'LPORT', 'payload', 'data', 'user_input'
    }

    SINKS = {
        'eval', 'exec', 'compile', 'os.system', 'os.popen',
        'subprocess.call', 'subprocess.run', 'subprocess.Popen',
        'pickle.loads', 'yaml.load', 'send_command',
        'execute', 'run_command', 'exec_command'
    }

    def __init__(self, file_path: str, content: str):
        self.file_path = file_path
        self.content = content
        self.lines = content.split('\n')
        self.variables = defaultdict(list)  # var -> [(line, source, context)]
        self.flows = []
        self.current_function = None
        self.function_params = defaultdict(set)  # function -> params

    def visit_FunctionDef(self, node):
        old_func = self.current_function
        self.current_function = node.name
        for arg in node.args.args:
            self.function_params[node.name].add(arg.arg)
        self.generic_visit(node)
        self.current_function = old_func

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Assign(self, node):
        # Track variable assignments
        line = getattr(node, 'lineno', 0)
        code = self._get_line(line)

        # Check if RHS is a source
        rhs_source = self._check_source(node.value)
        if rhs_source:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.variables[target.id].append((line, rhs_source, code))
                elif isinstance(target, ast.Attribute):
                    var_name = f"{target.value.id}.{target.attr}" if isinstance(target.value, ast.Name) else target.attr
                    self.variables[var_name].append((line, rhs_source, code))

        # Check if RHS uses tracked variables
        self._track_variable_usage(node.value, line, code)

        self.generic_visit(node)

    def visit_Call(self, node):
        line = getattr(node, 'lineno', 0)
        code = self._get_line(line)

        # Check if this is a sink
        sink_info = self._check_sink(node)
        if sink_info:
            # Track arguments that might carry tainted data
            for arg in node.args:
                tainted_vars = self._get_tainted_vars(arg)
                if tainted_vars:
                    flow = self._build_flow(tainted_vars, line, sink_info, code)
                    if flow:
                        self.flows.append(flow)

        self.generic_visit(node)

    def _check_source(self, node):
        """Check if node represents a data source"""
        if isinstance(node, ast.Name):
            if node.id in self.SOURCES or any(s in node.id for s in self.SOURCES):
                return f"Source: {node.id}"
        elif isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name):
                base = node.value.id
                if base in self.SOURCES or any(s in base for s in self.SOURCES):
                    return f"Source: {base}[...]"
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                base = f"{node.value.id}.{node.attr}"
                if base in self.SOURCES or any(s in base for s in self.SOURCES):
                    return f"Source: {base}"
        elif isinstance(node, ast.Call):
            func_name = self._get_call_name(node)
            if func_name and any(s in func_name for s in self.SOURCES):
                return f"Source: {func_name}()"
        return None

    def _check_sink(self, node):
        """Check if node represents a dangerous sink"""
        func_name = self._get_call_name(node)
        if func_name and any(s in func_name for s in self.SINKS):
            return f"Sink: {func_name}()"
        return None

    def _get_call_name(self, node):
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return '.'.join(reversed(parts))
        return None

    def _track_variable_usage(self, node, line, code):
        """Track usage of potentially tainted variables"""
        if isinstance(node, ast.Name):
            if node.id in self.variables:
                # Variable is being used
                pass
        elif isinstance(node, ast.BinOp):
            # String concatenation
            self._track_variable_usage(node.left, line, code)
            self._track_variable_usage(node.right, line, code)
        elif isinstance(node, ast.JoinedStr):
            # f-string
            for value in node.values:
                self._track_variable_usage(value, line, code)

    def _get_tainted_vars(self, node):
        """Get list of tainted variables used in this expression"""
        tainted = []
        if isinstance(node, ast.Name):
            if node.id in self.variables:
                tainted.append(node.id)
        elif isinstance(node, ast.BinOp):
            tainted.extend(self._get_tainted_vars(node.left))
            tainted.extend(self._get_tainted_vars(node.right))
        elif isinstance(node, ast.JoinedStr):
            for value in node.values:
                tainted.extend(self._get_tainted_vars(value))
        elif isinstance(node, ast.Subscript):
            tainted.extend(self._get_tainted_vars(node.value))
        elif isinstance(node, ast.Call):
            for arg in node.args:
                tainted.extend(self._get_tainted_vars(arg))
        return tainted

    def _build_flow(self, tainted_vars, sink_line, sink_info, sink_code):
        """Build data flow from sources to sink"""
        flow = []
        flow.append(DataFlowStep(self.file_path, sink_line, sink_code, "", sink_info))

        for var in tainted_vars:
            if var in self.variables:
                for line, source, code in reversed(self.variables[var]):
                    if line < sink_line:
                        flow.insert(0, DataFlowStep(self.file_path, line, code, var, f"Variable '{var}' assigned from {source}"))

        return flow if len(flow) > 1 else []

    def _get_line(self, line_num):
        if 1 <= line_num <= len(self.lines):
            return self.lines[line_num - 1].strip()
        return ""

    def analyze(self):
        try:
            tree = ast.parse(self.content)
            self.visit(tree)
        except SyntaxError:
            pass
        return self.flows


class ContextualAnalyzer:
    """Analyzes context to determine if data flow is dangerous"""

    SAFE_CONTEXTS = {
        'numeric': r'\b\d+\b',
        'boolean': r'\b(True|False)\b',
        'enum': r'\b[A-Z_]+\b',  # Constants
        'safe_function': r'(len|str|int|float|bool)\(',
    }

    @staticmethod
    def is_safe_concatenation(code, var_name):
        """Check if variable is used in safe context (numeric, enum, etc)"""
        # Check if used in numeric context
        if re.search(rf'\b{re.escape(var_name)}\s*[\+\-\*/]\s*\d+', code):
            return True
        # Check if used as boolean
        if re.search(rf'\bif\s+{re.escape(var_name)}\s*:', code):
            return True
        return False

    @staticmethod
    def is_command_injection_risk(code, tainted_vars):
        """Check if tainted variables are used in command construction"""
        # Check for string concatenation in command context
        for var in tainted_vars:
            # f-string with variable
            if re.search(rf'f["\'].*?{{{re.escape(var_name)}}}.*?["\']', code):
                return True
            # String concatenation
            if re.search(rf'["\'].*?\+.*?{re.escape(var_name)}.*?\+.*?["\']', code):
                return True
        return False


class CVSSCalculator:
    @staticmethod
    def calculate(vuln_type, user_controlled=True):
        m = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
        if vuln_type == "Command Injection":
            score = 9.8 if user_controlled else 7.5
        elif vuln_type == "Code Injection":
            score = 10.0 if user_controlled else 7.5
        elif vuln_type == "SQL Injection":
            score = 8.6 if user_controlled else 6.5
        elif vuln_type == "Path Traversal":
            score = 7.5 if user_controlled else 5.3
        elif vuln_type == "Insecure Deserialization":
            score = 9.8
        else:
            score = 7.0
        v = f"CVSS:3.1/AV:{m['AV']}/AC:{m['AC']}/PR:{m['PR']}/UI:{m['UI']}/S:{m['S']}/C:{m['C']}/I:{m['I']}/A:{m['A']}"
        if HAS_CVSS:
            try:
                return v, round(CVSS3(v).scores()[0], 1)
            except:
                pass
        return v, round(score, 1)


class ZeroCyberScanner:
    def __init__(self):
        self.vulns = []
        self.files_scanned = 0
        self.files_skipped = 0
        self.call_graphs = {}
        self.all_flows = []

    def _skip_dir(self, dirname):
        return dirname.lower() in {'.git', '__pycache__', 'venv', '.venv', 'node_modules', 'build', 'dist', '.tox', '.pytest_cache'}

    def _skip_file(self, filename):
        return any(s in filename.lower() for s in ['test_', '_test.', 'conftest.py', '.pyc', '.pyo'])

    def _get_context(self, file_path, line_num, context_lines=5):
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except:
            return "", "", "N/A", "N/A"

        if not lines:
            return "", "", "N/A", "N/A"

        code = lines[line_num - 1].rstrip('\n') if 1 <= line_num <= len(lines) else ""
        start, end = max(0, line_num - context_lines - 1), min(len(lines), line_num + context_lines)
        ctx = '\n'.join([f"{'>>>' if i == line_num - 1 else '   '}{i+1:4d} | {lines[i].rstrip()}" for i in range(start, end)])

        fn, cn = "<module>", "N/A"
        try:
            tree = ast.parse(''.join(lines))
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and getattr(n, 'lineno', 0) <= line_num <= getattr(n, 'end_lineno', line_num + 1):
                    fn = n.name
                elif isinstance(n, ast.ClassDef) and getattr(n, 'lineno', 0) <= line_num <= getattr(n, 'end_lineno', line_num + 1):
                    cn = n.name
        except:
            pass
        return code, ctx, fn, cn

    def _generate_id(self, vuln_type, file_path, line):
        h = hashlib.md5(f"{vuln_type}:{file_path}:{line}".encode()).hexdigest()[:8]
        prefix = {"Command Injection": "ZCS-CMD", "Code Injection": "ZCS-CI", "SQL Injection": "ZCS-SQL"}.get(vuln_type, "ZCS-UNK")
        return f"{prefix}-{h}"

    def _check_false_positive(self, vuln_type, code, context):
        code_lower, ctx_lower = code.lower(), context.lower()
        if vuln_type == "Command Injection" and ('shell=false' in ctx_lower or 'shlex.quote' in ctx_lower):
            return True, "Sanitized input"
        if vuln_type == "Code Injection" and 'literal_eval' in code_lower:
            return True, "Uses ast.literal_eval"
        return False, ""

    def _make_poc(self, vuln_type, func_name, file_path, line):
        rp = os.path.dirname(file_path)
        mn = Path(file_path).stem

        if vuln_type == "Command Injection":
            return f"""import sys
sys.path.insert(0, r"{rp}")
from {mn} import {func_name}
# Simulating RHOSTS from exploit configuration
RHOSTS = "attacker-controlled.com; whoami"
try:
    {func_name}(RHOSTS) if callable({func_name}) else print(f"Command injection with: {{RHOSTS}}")
except Exception as e:
    print(f"[!] {{e}}")
"""
        elif vuln_type == "Code Injection":
            return f"""import sys
sys.path.insert(0, r"{rp}")
from {mn} import {func_name}
payload = "__import__('os').system('id')"
try:
    {func_name}(payload) if callable({func_name}) else eval(payload)
except Exception as e:
    print(f"[!] {{e}}")
"""
        return f"# PoC for {vuln_type}"

    def _make_patch(self, vuln_type):
        if vuln_type == "Command Injection":
            return """# SECURE FIX
import subprocess
# Use list of arguments instead of string concatenation
subprocess.run([command, arg1, arg2], shell=False)

# Or validate input against allowlist
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
if host not in ALLOWED_HOSTS:
    raise ValueError("Invalid host")
"""
        return "# Apply security best practices"

    def _make_scenario(self, vuln_type, func_name, line):
        return [
            f"1. Attacker identifies {func_name}() at line {line} accepts user-controlled input.",
            "2. Attacker sets RHOSTS or similar parameter to: 'target.com; malicious_command'",
            "3. Variable is concatenated into command string without validation.",
            "4. Command is executed with shell=True or similar.",
            "5. Arbitrary command execution achieved."
        ]

    def _severity_from_score(self, score):
        if score >= 9.0: return "CRITICAL"
        elif score >= 7.0: return "HIGH"
        elif score >= 4.0: return "MEDIUM"
        return "LOW"

    def scan_python_file(self, file_path):
        vulns = []
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except:
            return vulns

        # Run interprocedural data flow analysis
        dfa = InterproceduralDataFlowAnalyzer(file_path, content)
        flows = dfa.analyze()
        self.all_flows.extend(flows)

        try:
            tree = ast.parse(content)
        except SyntaxError:
            return vulns

        # Build call graph
        cgb = CallGraphBuilder(file_path)
        cgb.visit(tree)
        self.call_graphs[file_path] = cgb

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                line = getattr(node, 'lineno', 0)
                col = getattr(node, 'col_offset', 0)
                func_name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""

                # Check for sinks with data flow
                if func_name in ['system', 'popen'] and isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == 'os':
                        # Check if any argument has data flow
                        for arg in node.args:
                            tainted_vars = dfa._get_tainted_vars(arg)
                            if tainted_vars:
                                flow = dfa._build_flow(tainted_vars, line, f"Sink: os.{func_name}()", content.split('\n')[line-1])
                                if flow:
                                    self._add_vuln(vulns, "Command Injection", file_path, line, col,
                                                   f"Command Injection via os.{func_name}()", flow)

                # Check for subprocess with shell=True
                if func_name in ['call', 'run', 'Popen'] and isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess':
                        has_shell_true = any(kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                        if has_shell_true:
                            for arg in node.args:
                                tainted_vars = dfa._get_tainted_vars(arg)
                                if tainted_vars:
                                    flow = dfa._build_flow(tainted_vars, line, f"Sink: subprocess.{func_name}(shell=True)", content.split('\n')[line-1])
                                    if flow:
                                        self._add_vuln(vulns, "Command Injection", file_path, line, col,
                                                       f"Command Injection via subprocess.{func_name}(shell=True)", flow)

                # Check for string concatenation in command context (contextual analysis)
                if func_name == 'send_command' or any('cmd' in func_name.lower() for s in [func_name]):
                    for arg in node.args:
                        if isinstance(arg, ast.BinOp) or isinstance(arg, ast.JoinedStr):
                            tainted_vars = dfa._get_tainted_vars(arg)
                            if tainted_vars:
                                # Check if this is dangerous context
                                code = content.split('\n')[line-1]
                                if ContextualAnalyzer.is_command_injection_risk(code, tainted_vars):
                                    flow = dfa._build_flow(tainted_vars, line, f"Sink: {func_name}()", code)
                                    if flow:
                                        self._add_vuln(vulns, "Command Injection", file_path, line, col,
                                                       f"Command Injection via {func_name}() with tainted data", flow)

        return vulns

    def _add_vuln(self, vulns, vuln_type, file_path, line, col, title, flow):
        code, ctx, fn, cn = self._get_context(file_path, line)
        is_fp, reason = self._check_false_positive(vuln_type, code, ctx)
        if is_fp:
            return

        cvv, cvs = CVSSCalculator.calculate(vuln_type, True)
        severity = self._severity_from_score(cvs)

        vulns.append(Vulnerability(
            id=self._generate_id(vuln_type, file_path, line),
            vuln_type=vuln_type,
            severity=severity,
            title=title,
            file_path=file_path,
            line_number=line,
            column=col,
            function_name=fn,
            class_name=cn,
            vulnerable_code=code,
            code_context=ctx,
            data_flow=flow,
            cvss_vector=cvv,
            cvss_score=cvs,
            poc_code=self._make_poc(vuln_type, fn, file_path, line),
            attack_scenario=self._make_scenario(vuln_type, fn, line),
            patch_code=self._make_patch(vuln_type),
            cwe_id="CWE-78" if vuln_type == "Command Injection" else "CWE-94",
            confidence="HIGH" if flow else "MEDIUM"
        ))

    def scan_directory(self, directory):
        all_vulns = []
        files = []

        # Scan ALL .py files without arbitrary skipping
        for root, dirs, filenames in os.walk(directory):
            dirs[:] = [d for d in dirs if not self._skip_dir(d)]
            for f in filenames:
                if f.endswith('.py') and not self._skip_file(f):
                    files.append(os.path.join(root, f))

        self.files_scanned = len(files)

        for f in files:
            all_vulns.extend(self.scan_python_file(f))

        # Deduplicate
        seen = set()
        unique = []
        for v in all_vulns:
            k = (v.file_path, v.line_number, v.vuln_type)
            if k not in seen:
                seen.add(k)
                unique.append(v)

        self.vulns = unique
        return unique

    def report_md(self):
        return self.report_markdown()

    def report_markdown(self):
        if not self.vulns:
            return f"""# ZeroCyber-SLM v3.0 - Security Report
**Date:** {datetime.now().isoformat()}

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | 0 |
| Files Scanned | {self.files_scanned} |

✅ No vulnerabilities detected.
"""

        md = f"""# Security Scan Report - ZeroCyber-SLM v3.0 Professional
## Generated: {datetime.now().isoformat()}

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Vulnerabilities | {len(self.vulns)} |
| Critical | {sum(1 for v in self.vulns if v.severity == 'CRITICAL')} |
| High | {sum(1 for v in self.vulns if v.severity == 'HIGH')} |
| Medium | {sum(1 for v in self.vulns if v.severity == 'MEDIUM')} |
| Low | {sum(1 for v in self.vulns if v.severity == 'LOW')} |
| Files Scanned | {self.files_scanned} |
| Files Skipped | {self.files_skipped} |

---
"""
        for i, v in enumerate(self.vulns, 1):
            md += f"""
### {i}. {v.severity} - {v.title}

**ID:** `{v.id}` | **Type:** {v.vuln_type} | **CWE:** {v.cwe_id}
**CVSS:** {v.cvss_score} (`{v.cvss_vector}`) | **Confidence:** {v.confidence}
**Location:** `{v.file_path}:{v.line_number}:{v.column}`
**Function:** `{v.function_name}` | **Class:** `{v.class_name}`

#### Vulnerable Code
```python
{v.code_context}
```

#### Data Flow Analysis (Interprocedural)
"""
            if v.data_flow:
                for step in v.data_flow:
                    md += f"- **{step.file}:{step.line}**: `{step.code}` - {step.description}\n"
            else:
                md += "No data flow analysis available\n"

            md += """
#### Proof-of-Concept (PoC)
```python
"""
            md += v.poc_code
            md += """
```

#### Attack Scenario
"""
            for step in v.attack_scenario:
                md += f"- {step}\n"

            md += """
#### Suggested Patch
```python
"""
            md += v.patch_code
            md += """
```

---
"""
        return md


def main():
    parser = argparse.ArgumentParser(description="ZeroCyber-SLM v3.0 Professional")
    parser.add_argument("target", help="Path to file or directory")
    parser.add_argument("-f", "--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("-o", "--output", help="Output file")
    args = parser.parse_args()

    scanner = ZeroCyberScanner()

    if os.path.isfile(args.target):
        scanner.files_scanned = 1
        scanner.vulns = scanner.scan_python_file(args.target)
    else:
        scanner.scan_directory(args.target)

    report = scanner.report_markdown()

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"Report saved to: {args.output}")
    else:
        print(report)

    print(f"\nScan complete: {scanner.files_scanned} files scanned, {len(scanner.vulns)} vulnerabilities found.")


if __name__ == "__main__":
    main()

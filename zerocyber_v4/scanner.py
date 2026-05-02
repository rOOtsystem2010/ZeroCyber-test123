"""
Scanner for ZeroCyber-SLM v6.1

Full coverage scanning with advanced taint analysis, dynamic CVSS scoring, and API-specific rules.
"""

import ast
import os
import hashlib
from pathlib import Path
from typing import List, Dict, Optional, Set, Any
from dataclasses import dataclass, field
from datetime import datetime

from context_analyzer import ContextAnalyzer
from knowledge_base import KnowledgeBase


@dataclass
class Vulnerability:
    """Represents a security vulnerability"""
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
    cwe_id: str
    confidence: str
    risk_score: float
    is_test_file: bool
    is_withdrawn: bool = False
    withdrawal_reason: str = ""
    taint_path: List[str] = field(default_factory=list)
    cvss_score: float = 5.0  # v6.1: Dynamic CVSS score
    cvss_vector: str = ""  # v6.1: CVSS vector string
    remediation: str = ""  # v6.1: Remediation advice


@dataclass
class ScanResult:
    """Result of a security scan"""
    vulnerabilities: List[Vulnerability]
    files_scanned: int
    files_skipped: int
    total_files: int
    total_lines: int
    scan_duration: float
    skip_reasons: Dict[str, int] = field(default_factory=dict)


class Scanner:
    """Core scanner for security vulnerabilities with full coverage"""

    # Directories to ALWAYS skip (build artifacts, vcs, caches)
    SKIP_DIRECTORIES = {
        '.git', '.hg', '.svn', '__pycache__', 'venv', '.venv', 'env',
        'node_modules', '.npm', 'bower_components', 'build', 'dist',
        '.tox', '.mypy_cache', '.pytest_cache', 'target', 'bin', 'obj'
    }

    # Supported file extensions
    SUPPORTED_EXTENSIONS = {'.py', '.js', '.ts', '.jsx', '.tsx', '.go', '.rs', '.java', '.php'}

    def __init__(self, project_path: str, knowledge_base: KnowledgeBase = None, skip_tests: bool = False):
        """
        Initialize Scanner

        Args:
            project_path: Path to the project to scan
            knowledge_base: KnowledgeBase instance
            skip_tests: Whether to skip test files (default False for v6.0)
        """
        self.project_path = Path(project_path)
        self.knowledge_base = knowledge_base or KnowledgeBase()
        self.context_analyzer = ContextAnalyzer(project_path)
        self.skip_tests = skip_tests
        self.vulnerabilities = []
        self.files_scanned = 0
        self.files_skipped = 0
        self.total_files = 0
        self.skip_reasons = {}

    def scan_directory(self) -> ScanResult:
        """
        Scan entire directory or single file for vulnerabilities with full coverage

        Returns:
            ScanResult with findings and coverage statistics
        """
        start_time = datetime.now()
        self.vulnerabilities = []
        self.files_scanned = 0
        self.files_skipped = 0
        self.total_files = 0
        self.skip_reasons = {}

        # Check if project_path is a file
        if self.project_path.is_file():
            self.total_files = 1
            if self.project_path.suffix in self.SUPPORTED_EXTENSIONS:
                self.scan_file(str(self.project_path))
                self.files_scanned = 1
            else:
                self.files_skipped = 1
                self.skip_reasons['unsupported_extension'] = 1
            duration = (datetime.now() - start_time).total_seconds()
            return ScanResult(
                vulnerabilities=self.vulnerabilities,
                files_scanned=self.files_scanned,
                files_skipped=self.files_skipped,
                total_files=self.total_files,
                total_lines=0,
                scan_duration=duration,
                skip_reasons=self.skip_reasons
            )

        # Find all supported files
        all_files = []
        for root, dirs, filenames in os.walk(self.project_path):
            # Skip build directories
            dirs[:] = [d for d in dirs if d.lower() not in self.SKIP_DIRECTORIES]

            for filename in filenames:
                filepath = Path(root) / filename
                if filepath.suffix in self.SUPPORTED_EXTENSIONS:
                    all_files.append(filepath)

        self.total_files = len(all_files)

        # Scan each file
        for filepath in all_files:
            filepath_str = str(filepath)

            # Check if test file (only if skip_tests is True)
            if self.skip_tests and self.context_analyzer.is_test_file(filepath_str):
                self.files_skipped += 1
                self.skip_reasons['test_file'] = self.skip_reasons.get('test_file', 0) + 1
                continue

            # Scan the file
            self.scan_file(filepath_str)
            self.files_scanned += 1

        duration = (datetime.now() - start_time).total_seconds()

        return ScanResult(
            vulnerabilities=self.vulnerabilities,
            files_scanned=self.files_scanned,
            files_skipped=self.files_skipped,
            total_files=self.total_files,
            total_lines=0,
            scan_duration=duration,
            skip_reasons=self.skip_reasons
        )

    def scan_file(self, filepath: str) -> List[Vulnerability]:
        """
        Scan a single file for vulnerabilities using v6.0 advanced taint analysis

        Args:
            filepath: Path to the file

        Returns:
            List of vulnerabilities found
        """
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except (IOError, UnicodeDecodeError):
            return []

        if not content.strip():
            return []

        # Check if test file
        is_test = self.context_analyzer.is_test_file(filepath)
        if self.skip_tests and is_test:
            return []

        # Parse AST (Python only)
        tree = None
        if filepath.endswith('.py'):
            try:
                tree = ast.parse(content)
            except SyntaxError:
                return []

        file_vulns = []

        # Only Python files get AST-based taint analysis
        if tree:
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = self._get_call_name(node)
                    line = getattr(node, 'lineno', 0)
                    col = getattr(node, 'col_offset', 0)

                    # Use v6.0 advanced taint analysis
                    context_result = self.context_analyzer.analyze_sink(
                        node, filepath, content, tree
                    )

                    # Skip if not vulnerable or whitelisted
                    if not context_result.is_vulnerable:
                        continue

                    # Skip if should not report
                    if not context_result.should_report:
                        continue

                    # Get code context
                    code, code_ctx, fn_name, cn_name = self._get_code_context(
                        content, line, filepath
                    )

                    # Determine CWE based on sink type
                    sink_type = self.context_analyzer.DANGEROUS_SINKS.get(func_name, 'UNKNOWN')
                    cwe_map = {
                        'Code Injection': 'CWE-94',
                        'Command Injection': 'CWE-78',
                        'Insecure Deserialization': 'CWE-502',
                        'Server-Side Request Forgery (SSRF)': 'CWE-918',
                        'Path Traversal': 'CWE-22'
                    }
                    cwe_id = cwe_map.get(sink_type, 'CWE-UNKNOWN')

                    # Build taint info for description
                    taint_info = ""
                    if context_result.taint_analysis:
                        taint = context_result.taint_analysis
                        taint_info = f" | Source: {taint.source_type} (line {taint.origin_line})"

                    vuln = Vulnerability(
                        id=self._generate_id(func_name, filepath, line),
                        vuln_type=sink_type,
                        severity=context_result.report_severity,
                        title=f"{sink_type} via {func_name}{taint_info}",
                        file_path=filepath,
                        line_number=line,
                        column=col,
                        function_name=fn_name,
                        class_name=cn_name,
                        vulnerable_code=code,
                        code_context=code_ctx,
                        cwe_id=cwe_id,
                        confidence=context_result.confidence,  # v6.1: Use confidence from context analyzer
                        risk_score=context_result.risk_score,
                        is_test_file=is_test,
                        is_withdrawn=False,
                        withdrawal_reason="",
                        taint_path=context_result.taint_path,
                        cvss_score=context_result.cvss_score,  # v6.1: Dynamic CVSS score
                        cvss_vector=context_result.cvss_vector,  # v6.1: CVSS vector
                        remediation=context_result.remediation  # v6.1: Remediation advice
                    )

                    file_vulns.append(vuln)

        self.vulnerabilities.extend(file_vulns)
        return file_vulns

    def _get_call_name(self, node: ast.Call) -> str:
        """Extract function call name"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            # Handle nested attributes
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return '.'.join(reversed(parts))
        return ""

    def _get_code_context(self, content: str, line_num: int, filepath: str) -> tuple:
        """Get code context around a line"""
        lines = content.split('\n')
        code = lines[line_num - 1].rstrip('\n') if 1 <= line_num <= len(lines) else ""

        # Get context (3 lines before and after)
        start = max(0, line_num - 4)
        end = min(len(lines), line_num + 3)
        context_lines = []
        for i in range(start, end):
            prefix = '>>>' if i == line_num - 1 else '   '
            context_lines.append(f"{prefix}{i+1:4d} | {lines[i].rstrip()}")

        context = '\n'.join(context_lines)

        # Get function and class name
        fn_name, cn_name = "<module>", "N/A"
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if getattr(node, 'lineno', 0) <= line_num <= getattr(node, 'end_lineno', line_num):
                        fn_name = node.name
                elif isinstance(node, ast.ClassDef):
                    if getattr(node, 'lineno', 0) <= line_num <= getattr(node, 'end_lineno', line_num):
                        cn_name = node.name
        except SyntaxError:
            pass

        return code, context, fn_name, cn_name

    def _generate_id(self, pattern: str, filepath: str, line: int) -> str:
        """Generate unique vulnerability ID"""
        hash_input = f"{pattern}:{filepath}:{line}".encode()
        hash_val = hashlib.md5(hash_input).hexdigest()[:8]
        prefix = "ZCS-CMD" if "system" in pattern or "subprocess" in pattern else "ZCS-CI"
        return f"{prefix}-{hash_val}"

    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics"""
        severity_counts = {}
        for vuln in self.vulnerabilities:
            severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1

        return {
            'total_vulnerabilities': len(self.vulnerabilities),
            'files_scanned': self.files_scanned,
            'files_skipped': self.files_skipped,
            'total_files': self.total_files,
            'coverage_percentage': (self.files_scanned / self.total_files * 100) if self.total_files > 0 else 0,
            'severity_breakdown': severity_counts,
            'test_file_vulnerabilities': sum(1 for v in self.vulnerabilities if v.is_test_file),
            'withdrawn_vulnerabilities': sum(1 for v in self.vulnerabilities if v.is_withdrawn),
            'skip_reasons': self.skip_reasons
        }

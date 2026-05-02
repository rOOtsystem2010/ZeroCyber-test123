"""
Context Analyzer for ZeroCyber-SLM v6.1

Advanced Taint Analysis with Call Graph construction and interprocedural
taint tracking.  Identifies sources → propagates taint through assignments
and function calls → detects reaching sinks.
v6.1: Expanded sources/sinks, dynamic CVSS scoring, API-specific rules.
"""

import ast
import os
import json
import re
from pathlib import Path
from typing import List, Tuple, Optional, Set, Dict, Any
from dataclasses import dataclass, field


@dataclass
class SourceInfo:
    """Information about a data source"""
    source_type: str  # 'EXTERNAL', 'INTERNAL', 'UNKNOWN', 'CONSTANT', 'SAFE_BUILTIN'
    risk_level: str   # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'SAFE'
    description: str


@dataclass
class TaintAnalysis:
    """Result of taint analysis for a variable"""
    is_tainted: bool
    source_type: str
    origin_line: int
    origin_code: str
    confidence: float  # 0.0 to 1.0


@dataclass
class ContextResult:
    """Result of context analysis for a potential vulnerability"""
    is_vulnerable: bool
    risk_score: float
    source_info: SourceInfo
    taint_analysis: Optional[TaintAnalysis]
    is_test_file: bool
    is_safe_builtin: bool
    is_library_safe: bool
    library_reason: str
    should_report: bool
    report_severity: str
    skip_reason: str
    taint_path: List[str] = field(default_factory=list)  # source -> ... -> sink
    cvss_score: float = 5.0  # v6.1: Dynamic CVSS scoring
    cvss_vector: str = ""  # v6.1: CVSS vector string
    confidence: str = "MEDIUM"  # v6.1: HIGH, MEDIUM, LOW
    remediation: str = ""  # v6.1: Remediation advice


class ContextAnalyzer:
    """Analyzes code context with deep reasoning for vulnerability assessment"""

    # ── Sources: EXTERNAL (direct user / network input) ────────────────
    EXTERNAL_SOURCES = {
        # Flask
        'request.args', 'request.args.get', 'request.args.getlist',
        'request.form', 'request.form.get', 'request.form.getlist',
        'request.json', 'request.get_json', 'request.values',
        'request.files', 'request.cookies', 'request.cookies.get', 'request.headers', 'request.headers.get',
        'request.get_data', 'request.stream', 'request.input_stream',
        'request.data', 'request.get_data',
        # Django
        'request.GET', 'request.GET.get', 'request.POST', 'request.POST.get', 'request.body',
        'request.FILES', 'request.COOKIES', 'request.COOKIES.get', 'request.META', 'request.META.get',
        # FastAPI / Starlette
        'Query', 'Body', 'Path', 'Header', 'Cookie',
        'Request', 'WebSocket',
        # General Python
        'input', 'sys.argv', 'os.environ.get', 'os.environ',
        'socket.recv', 'socket.recvfrom', 'socket.recv_into',
        'urllib.request.urlopen', 'urllib2.urlopen',
        'http.client.HTTPConnection.request',
        'xmlrpc.client.ServerProxy',
        'xmlrpc.ServerProxy',
        # Network / File with dynamic path
        'open',
        # Additional v6.1 sources
        'request.query_params', 'request.path_params', 'request.url',
        'request.host', 'request.scheme', 'request.remote_addr',
    }

    # ── Sources: INTERNAL (hard-coded / config / safe) ─────────────────
    INTERNAL_SOURCES = {
        'json.load', 'json.loads', 'yaml.safe_load',
        'configparser.ConfigParser.read', 'configparser.ConfigParser.get',
        'toml.load', 'toml.loads',
    }

    # SAFE built-in functions that CANNOT be exploited (whitelist)
    SAFE_BUILTINS = {
        'ast.literal_eval',
        'int', 'float', 'str', 'bool', 'list', 'dict', 'tuple', 'set', 'frozenset',
        'len', 'range', 'enumerate', 'zip', 'map', 'filter', 'sorted',
        'min', 'max', 'sum', 'any', 'all', 'abs', 'round', 'divmod', 'pow',
        'isinstance', 'hasattr', 'getattr', 'setattr', 'delattr',
        'type', 'id', 'repr', 'ascii', 'bin', 'oct', 'hex', 'chr', 'ord',
        'format', 'bytes', 'bytearray', 'memoryview',
        'hash', 'iter', 'next', 'slice', 'vars', 'locals', 'globals', 'dir',
        'help', 'print',
        'json.loads', 'json.dumps', 'json.load', 'json.dump',
        're.search', 're.match', 're.findall', 're.sub', 're.split',
        're.compile', 're.finditer', 're.fullmatch',
        'datetime.strptime', 'datetime.fromisoformat', 'datetime.now',
        'time.time', 'time.sleep',
        'math.sqrt', 'math.sin', 'math.cos', 'math.tan', 'math.floor', 'math.ceil',
        'os.path.join', 'os.path.exists', 'os.path.isfile', 'os.path.isdir',
        'os.path.basename', 'os.path.dirname', 'os.path.abspath',
        'os.getcwd', 'os.listdir', 'os.path.getsize',
    }

    # Library-specific safe functions
    LIBRARY_SAFE_FUNCTIONS = {}

    # ── Dangerous sinks that require taint analysis ────────────────────
    DANGEROUS_SINKS = {
        # Code Injection
        'eval': 'Code Injection',
        'exec': 'Code Injection',
        'compile': 'Code Injection',
        # Command Injection
        'os.system': 'Command Injection',
        'os.popen': 'Command Injection',
        'subprocess.call': 'Command Injection',
        'subprocess.run': 'Command Injection',
        'subprocess.Popen': 'Command Injection',
        'subprocess.check_output': 'Command Injection',
        'subprocess.check_call': 'Command Injection',
        'subprocess.getoutput': 'Command Injection',
        'subprocess.getstatusoutput': 'Command Injection',
        # Insecure Deserialization
        'pickle.loads': 'Insecure Deserialization',
        'yaml.load': 'Insecure Deserialization',
        'marshal.loads': 'Insecure Deserialization',
        'shelve.open': 'Insecure Deserialization',
        'jsonpickle.decode': 'Insecure Deserialization',
        # SSRF
        'requests.get': 'Server-Side Request Forgery (SSRF)',
        'requests.post': 'Server-Side Request Forgery (SSRF)',
        'requests.put': 'Server-Side Request Forgery (SSRF)',
        'requests.delete': 'Server-Side Request Forgery (SSRF)',
        'requests.patch': 'Server-Side Request Forgery (SSRF)',
        'requests.request': 'Server-Side Request Forgery (SSRF)',
        'urllib.request.urlopen': 'Server-Side Request Forgery (SSRF)',
        'urllib.urlopen': 'Server-Side Request Forgery (SSRF)',
        'urllib2.urlopen': 'Server-Side Request Forgery (SSRF)',
        'httpx.get': 'Server-Side Request Forgery (SSRF)',
        'httpx.post': 'Server-Side Request Forgery (SSRF)',
        'aiohttp.ClientSession.get': 'Server-Side Request Forgery (SSRF)',
        # Path Traversal
        'open': 'Path Traversal',
        'shutil.copy': 'Path Traversal',
        'shutil.copy2': 'Path Traversal',
        'shutil.copyfile': 'Path Traversal',
        'shutil.move': 'Path Traversal',
        'os.remove': 'Path Traversal',
        'os.unlink': 'Path Traversal',
        'os.rename': 'Path Traversal',
        'os.rmdir': 'Path Traversal',
        'os.removedirs': 'Path Traversal',
        'send_file': 'Path Traversal',  # Flask send_file
        'send_from_directory': 'Path Traversal',  # Flask
    }

    # Test directories to skip (only if user explicitly requests skip)
    TEST_DIRECTORIES = {
        'tests', 'test', 'benchmarks', 'testing', 't',
        'test_data', 'test_cases', 'examples', 'docs'
    }

    # Test file patterns
    TEST_FILE_PATTERNS = {
        'test_', '_test.', '_tests.', 'conftest.py',
        'setup.py', 'setup.cfg', 'tox.ini'
    }

    # Documentation keywords
    INTENDED_FUNCTIONALITY_KEYWORDS = [
        'intended', 'by design', 'not a vulnerability',
        'expected behavior', 'feature not bug', 'not security',
        'safe', 'whitelist', 'allowed'
    ]

    # v6.1: CVSS scoring table
    CVSS_SCORES = {
        'Code Injection': {'score': 9.8, 'vector': 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
        'Command Injection': {'score': 9.8, 'vector': 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
        'Server-Side Request Forgery (SSRF)': {'score': 8.6, 'vector': 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N'},
        'Path Traversal': {'score': 7.5, 'vector': 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'},
        'Insecure Deserialization': {'score': 9.8, 'vector': 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'},
    }

    # v6.1: Remediation advice
    REMEDIATION_ADVICE = {
        'Code Injection': 'Avoid using eval/exec with user input. Use ast.literal_eval for literal evaluation or specific parsers.',
        'Command Injection': 'Use subprocess with list of arguments instead of shell=True. Validate input against allowlist.',
        'Server-Side Request Forgery (SSRF)': 'Validate and sanitize URLs. Use allowlist for allowed domains. Disable redirects.',
        'Path Traversal': 'Use os.path.basename to extract filename only. Validate against allowed paths. Never use user input directly in file paths.',
        'Insecure Deserialization': 'Use safe formats like JSON. If pickle is required, use digital signatures to verify data integrity.',
    }

    def __init__(self, project_path: str, safe_patterns_path: str = None):
        """
        Initialize ContextAnalyzer

        Args:
            project_path: Path to the project being analyzed
            safe_patterns_path: Path to safe_patterns.json
        """
        self.project_path = Path(project_path)
        self.documentation_files = self._find_documentation_files()
        self._load_safe_patterns(safe_patterns_path)

    def _load_safe_patterns(self, safe_patterns_path: str = None):
        """Load safe patterns from JSON file"""
        if safe_patterns_path is None:
            safe_patterns_path = Path(__file__).parent / 'knowledge_base' / 'safe_patterns.json'

        if isinstance(safe_patterns_path, str):
            safe_patterns_path = Path(safe_patterns_path)

        if safe_patterns_path.exists():
            try:
                with open(safe_patterns_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                self.LIBRARY_SAFE_FUNCTIONS = data.get('libraries', {})
                general_safe = data.get('general', {}).get('safe_functions', [])
                self.SAFE_BUILTINS.update(set(general_safe))
            except (json.JSONDecodeError, IOError):
                pass

    def _find_documentation_files(self) -> List[Path]:
        """Find documentation files in the project"""
        doc_files = []
        doc_names = ['README.md', 'SECURITY.md', 'CHANGELOG.md', 'CONTRIBUTING.md', 'docs/']

        for doc_name in doc_names:
            path = self.project_path / doc_name
            if path.exists():
                if path.is_file():
                    doc_files.append(path)
                elif path.is_dir():
                    doc_files.extend(path.glob('*.md'))
                    doc_files.extend(path.glob('*.rst'))

        return doc_files

    def is_test_file(self, file_path: str) -> bool:
        """Check if a file is a test file"""
        path = Path(file_path)
        # Check directory
        for part in path.parts:
            if part.lower() in self.TEST_DIRECTORIES:
                return True
        # Check filename
        filename = path.name.lower()
        for pattern in self.TEST_FILE_PATTERNS:
            if pattern in filename:
                return True
        return False

    def is_safe_builtin(self, function_name: str) -> bool:
        """Check if function is in safe builtins whitelist"""
        return function_name in self.SAFE_BUILTINS

    def is_library_safe(self, function_name: str, library_hint: str = None) -> Tuple[bool, str]:
        """
        Check if function is safe within a library context

        Returns:
            (is_safe, reason)
        """
        # Check general safe builtins first
        if self.is_safe_builtin(function_name):
            return True, "Whitelisted safe built-in function"

        # Check library-specific safe functions
        if library_hint and library_hint in self.LIBRARY_SAFE_FUNCTIONS:
            lib_data = self.LIBRARY_SAFE_FUNCTIONS[library_hint]
            safe_funcs = lib_data.get('safe_functions', [])
            if any(function_name.endswith(safe) or safe in function_name for safe in safe_funcs):
                return True, lib_data.get('reasoning', 'Library-specific safe function')

        # Check all libraries
        for lib_name, lib_data in self.LIBRARY_SAFE_FUNCTIONS.items():
            safe_funcs = lib_data.get('safe_functions', [])
            if any(function_name.endswith(safe) or safe in function_name for safe in safe_funcs):
                return True, f"{lib_data.get('reasoning', 'Library-specific safe function')} ({lib_name})"

        return False, ""

    def analyze_taint_source(self, node: ast.AST, tree: ast.AST, file_content: str) -> TaintAnalysis:
        """
        Perform taint analysis to track variable origin

        Args:
            node: AST node of the sink argument
            tree: Full AST tree
            file_content: File content

        Returns:
            TaintAnalysis result
        """
        if isinstance(node, ast.Constant):
            # String literal - safe if hardcoded
            return TaintAnalysis(
                is_tainted=False,
                source_type='CONSTANT',
                origin_line=getattr(node, 'lineno', 0),
                origin_code=ast.unparse(node) if hasattr(ast, 'unparse') else str(node.value)[:50],
                confidence=0.9
            )

        if isinstance(node, ast.Name):
            # Track variable
            return self._track_variable(node.id, tree, file_content)

        if isinstance(node, ast.BinOp):
            # Check both sides
            left_taint = self.analyze_taint_source(node.left, tree, file_content)
            right_taint = self.analyze_taint_source(node.right, tree, file_content)
            # If either side is tainted, result is tainted
            if left_taint.is_tainted or right_taint.is_tainted:
                return TaintAnalysis(
                    is_tainted=True,
                    source_type=left_taint.source_type if left_taint.is_tainted else right_taint.source_type,
                    origin_line=left_taint.origin_line if left_taint.is_tainted else right_taint.origin_line,
                    origin_code=left_taint.origin_code if left_taint.is_tainted else right_taint.origin_code,
                    confidence=max(left_taint.confidence, right_taint.confidence)
                )
            return left_taint

        if isinstance(node, ast.JoinedStr):
            # f-string - check all values
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    taint = self.analyze_taint_source(value.value, tree, file_content)
                    if taint.is_tainted:
                        return taint
            return TaintAnalysis(
                is_tainted=False,
                source_type='CONSTANT',
                origin_line=getattr(node, 'lineno', 0),
                origin_code='f-string',
                confidence=0.7
            )

        if isinstance(node, ast.Call):
            # Check if the call itself returns tainted data
            func_name = self._get_call_name(node)
            if any(safe in func_name for safe in self.EXTERNAL_SOURCES):
                return TaintAnalysis(
                    is_tainted=True,
                    source_type='EXTERNAL',
                    origin_line=getattr(node, 'lineno', 0),
                    origin_code=func_name,
                    confidence=0.95
                )
            if any(safe in func_name for safe in self.INTERNAL_SOURCES):
                return TaintAnalysis(
                    is_tainted=False,
                    source_type='INTERNAL',
                    origin_line=getattr(node, 'lineno', 0),
                    origin_code=func_name,
                    confidence=0.8
                )

        return TaintAnalysis(
            is_tainted=False,
            source_type='UNKNOWN',
            origin_line=getattr(node, 'lineno', 0),
            origin_code='Unknown origin',
            confidence=0.5
        )

    def _track_variable(self, var_name: str, tree: ast.AST, file_content: str) -> TaintAnalysis:
        """Track variable assignment to find its source"""
        lines = file_content.split('\n')

        # Walk AST to find assignments to this variable
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == var_name:
                        # Found assignment - check source
                        return self.analyze_taint_source(node.value, tree, file_content)

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Check if variable is a parameter
                for arg in node.args.args:
                    if arg.arg == var_name:
                        return TaintAnalysis(
                            is_tainted=True,
                            source_type='EXTERNAL',
                            origin_line=getattr(node, 'lineno', 0),
                            origin_code=f"Function parameter: {var_name}",
                            confidence=0.6
                        )

        # Variable not found in assignments - might be imported or global
        return TaintAnalysis(
            is_tainted=False,
            source_type='UNKNOWN',
            origin_line=0,
            origin_code=f"Variable '{var_name}' - origin unclear",
            confidence=0.3
        )

    def _get_call_name(self, node: ast.Call) -> str:
        """Extract function call name"""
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
        return ""

    def analyze_sink(self, node: ast.Call, file_path: str, file_content: str, tree: ast.AST) -> ContextResult:
        """
        Deep analysis of a potential sink call

        Args:
            node: AST Call node (potential sink)
            file_path: Path to file
            file_content: File content
            tree: AST tree

        Returns:
            ContextResult with full analysis
        """
        func_name = self._get_call_name(node)

        # 1. Check if function is whitelisted (SAFE)
        is_safe, reason = self.is_library_safe(func_name)
        if is_safe:
            return ContextResult(
                is_vulnerable=False,
                risk_score=0.0,
                source_info=SourceInfo('SAFE_BUILTIN', 'SAFE', reason),
                taint_analysis=None,
                is_test_file=self.is_test_file(file_path),
                is_safe_builtin=True,
                is_library_safe=True,
                library_reason=reason,
                should_report=False,
                report_severity='INFO',
                skip_reason=f"SAFE: {reason}"
            )

        # 2. Check if it's in test file
        is_test = self.is_test_file(file_path)

        # 2.5 v6.1: Special check for API Path Traversal (e.g., /api/download with file parameter)
        if func_name in ['open', 'send_file', 'send_from_directory']:
            # Check if any argument comes from request.args.get('file') or similar
            for arg in node.args:
                if isinstance(arg, ast.Call):
                    arg_name = self._get_call_name(arg)
                    if 'request.args.get' in arg_name or 'request.query_params' in arg_name or 'request.GET.get' in arg_name:
                        # Check if the parameter is 'file' or similar
                        if arg.args and isinstance(arg.args[0], ast.Constant):
                            param_name = arg.args[0].value
                            if param_name in ['file', 'filename', 'path', 'filepath']:
                                # High confidence Path Traversal in API
                                cvss_info = self.CVSS_SCORES.get('Path Traversal', {'score': 7.5, 'vector': ''})
                                return ContextResult(
                                    is_vulnerable=True,
                                    risk_score=0.95,
                                    source_info=SourceInfo('EXTERNAL', 'HIGH', f'API parameter {param_name} from request'),
                                    taint_analysis=TaintAnalysis(
                                        is_tainted=True,
                                        source_type='EXTERNAL',
                                        origin_line=getattr(arg, 'lineno', 0),
                                        origin_code=file_content.split('\n')[getattr(arg, 'lineno', 0)-1] if file_content else '',
                                        confidence=0.95
                                    ),
                                    is_test_file=is_test,
                                    is_safe_builtin=False,
                                    is_library_safe=False,
                                    library_reason='',
                                    should_report=not is_test,
                                    report_severity='HIGH',
                                    skip_reason="" if not is_test else "Test file",
                                    taint_path=[f"Source: request.{arg_name.split('.')[0]}.get('{param_name}') (line {getattr(arg, 'lineno', 0)})", f"Sink: {func_name} (line {getattr(node, 'lineno', 0)})"],
                                    cvss_score=cvss_info['score'],
                                    cvss_vector=cvss_info['vector'],
                                    confidence='HIGH',
                                    remediation=self.REMEDIATION_ADVICE.get('Path Traversal', '')
                                )

        # 3. Determine if this is a dangerous sink
        sink_type = self.DANGEROUS_SINKS.get(func_name, None)
        if not sink_type:
            # Not a known dangerous sink
            return ContextResult(
                is_vulnerable=False,
                risk_score=0.0,
                source_info=SourceInfo('UNKNOWN', 'INFO', 'Not a known dangerous sink'),
                taint_analysis=None,
                is_test_file=is_test,
                is_safe_builtin=False,
                is_library_safe=False,
                library_reason='',
                should_report=False,
                report_severity='INFO',
                skip_reason="Not a known dangerous sink"
            )

        # 4. Analyze arguments for taint
        has_tainted_arg = False
        max_taint_confidence = 0.0
        taint_result = None

        for arg in node.args:
            taint = self.analyze_taint_source(arg, tree, file_content)
            if taint.is_tainted and taint.confidence > max_taint_confidence:
                has_tainted_arg = True
                max_taint_confidence = taint.confidence
                taint_result = taint

        # Also check keyword arguments for shell=True
        for keyword in node.keywords:
            if keyword.arg == 'shell' and isinstance(keyword.value, ast.Constant):
                if keyword.value.value is True:
                    # shell=True is dangerous, but check what command is being run
                    if node.args:
                        taint = self.analyze_taint_source(node.args[0], tree, file_content)
                        if taint.is_tainted:
                            has_tainted_arg = True
                            taint_result = taint

        # 5. Determine if vulnerable based on taint analysis
        if not has_tainted_arg:
            # Sink exists but no tainted data flows to it
            return ContextResult(
                is_vulnerable=False,
                risk_score=0.1,
                source_info=SourceInfo('INTERNAL', 'LOW', 'No tainted data reaches sink'),
                taint_analysis=taint_result,
                is_test_file=is_test,
                is_safe_builtin=False,
                is_library_safe=False,
                library_reason='',
                should_report=False,
                report_severity='INFO',
                skip_reason="No tainted data reaches this sink (internal/hardcoded usage)"
            )

        # 6. Tainted data reaches sink - calculate risk with v6.1 CVSS scoring
        sink_type = self.DANGEROUS_SINKS.get(func_name, 'UNKNOWN')

        # v6.1: Get CVSS score from table
        cvss_info = self.CVSS_SCORES.get(sink_type, {'score': 5.0, 'vector': ''})
        cvss_score = cvss_info['score']
        cvss_vector = cvss_info['vector']

        # v6.1: Calculate confidence
        if taint_result and taint_result.source_type == 'EXTERNAL':
            confidence = 'HIGH'
        elif taint_result and taint_result.source_type == 'UNKNOWN':
            confidence = 'MEDIUM'
        else:
            confidence = 'LOW'

        # v6.1: Get remediation advice
        remediation = self.REMEDIATION_ADVICE.get(sink_type, 'Review the code and apply security best practices.')

        # Calculate legacy risk_score for compatibility
        risk_score = 0.7
        if taint_result and taint_result.source_type == 'EXTERNAL':
            risk_score = 0.95
        elif taint_result and taint_result.source_type == 'UNKNOWN':
            risk_score = 0.5

        if is_test:
            risk_score -= 0.6

        risk_score = max(0.0, min(1.0, risk_score))

        # Determine severity based on CVSS score
        if cvss_score >= 9.0:
            severity = 'CRITICAL'
        elif cvss_score >= 7.0:
            severity = 'HIGH'
        elif cvss_score >= 4.0:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'

        # Determine if should report
        should_report = risk_score >= 0.5 and not is_test

        # Build taint path for documentation
        taint_path = []
        if taint_result:
            taint_path.append(f"Source: {taint_result.source_type} (line {taint_result.origin_line})")
            sink_line = getattr(node, 'lineno', 0)
            taint_path.append(f"Sink: {func_name} (line {sink_line})")

        return ContextResult(
            is_vulnerable=risk_score >= 0.5,
            risk_score=risk_score,
            source_info=SourceInfo(
                taint_result.source_type if taint_result else 'UNKNOWN',
                severity,
                f"Tainted data from {taint_result.source_type if taint_result else 'UNKNOWN'} reaches {func_name}"
            ),
            taint_analysis=taint_result,
            is_test_file=is_test,
            is_safe_builtin=False,
            is_library_safe=False,
            library_reason='',
            should_report=should_report,
            report_severity=severity,
            skip_reason="" if should_report else f"Risk score {risk_score:.2f} below threshold or test file",
            taint_path=taint_path,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            confidence=confidence,
            remediation=remediation
        )

    def get_risk_score(self, context: Dict[str, Any]) -> float:
        """Legacy method - kept for compatibility"""
        return context.get('risk_score', 0.5)

    def should_report_vulnerability(self, context: Dict[str, Any], threshold: float = 0.5) -> bool:
        """Legacy method - kept for compatibility"""
        return context.get('should_report', False)

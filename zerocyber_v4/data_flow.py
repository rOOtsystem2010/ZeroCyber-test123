"""
Data Flow Analyzer for ZeroCyber-SLM v4.0

Tracks data flow from sources to sinks across the codebase.
"""

import ast
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass


@dataclass
class DataFlowStep:
    """Represents a step in data flow"""
    file_path: str
    line_number: int
    code: str
    variable: str
    description: str
    source_type: str  # 'source', 'sink', 'intermediate'


@dataclass
class DataFlowPath:
    """Represents a complete data flow path from source to sink"""
    source: DataFlowStep
    sink: DataFlowStep
    intermediate_steps: List[DataFlowStep]
    is_tainted: bool


class DataFlowAnalyzer(ast.NodeVisitor):
    """Analyzes data flow in Python code"""

    # Data sources (user input, external data)
    SOURCES = {
        'request.args.get', 'request.form.get', 'request.json.get',
        'request.get_json', 'input', 'sys.argv', 'os.environ.get',
        'os.environ', 'flask.request', 'django.request'
    }

    # Data sinks (dangerous functions)
    SINKS = {
        'eval', 'exec', 'compile', 'os.system', 'os.popen',
        'subprocess.call', 'subprocess.run', 'subprocess.Popen',
        'pickle.loads', 'yaml.load', 'marshal.loads'
    }

    def __init__(self, file_path: str, content: str):
        """
        Initialize DataFlowAnalyzer

        Args:
            file_path: Path to the file being analyzed
            content: File content
        """
        self.file_path = file_path
        self.content = content
        self.lines = content.split('\n')
        self.variables = {}  # variable -> [(line, source, context)]
        self.flows = []
        self.current_function = None
        self.function_params = set()

    def visit_FunctionDef(self, node):
        """Visit function definition"""
        old_func = self.current_function
        self.current_function = node.name
        self.function_params = {arg.arg for arg in node.args.args}
        self.generic_visit(node)
        self.current_function = old_func

    def visit_AsyncFunctionDef(self, node):
        """Visit async function definition"""
        self.visit_FunctionDef(node)

    def visit_Assign(self, node):
        """Visit assignment statement"""
        line = getattr(node, 'lineno', 0)
        code = self._get_line(line)

        # Check if RHS is a source
        rhs_source = self._check_source(node.value)
        if rhs_source:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.variables[target.id].append((line, rhs_source, code))
                elif isinstance(target, ast.Attribute):
                    var_name = self._get_attribute_name(target)
                    if var_name:
                        self.variables[var_name].append((line, rhs_source, code))

        # Track variable usage
        self._track_variable_usage(node.value, line, code)

        self.generic_visit(node)

    def visit_Call(self, node):
        """Visit function call"""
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

    def _check_source(self, node) -> Optional[str]:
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
            attr_name = self._get_attribute_name(node)
            if attr_name and any(s in attr_name for s in self.SOURCES):
                return f"Source: {attr_name}"
        elif isinstance(node, ast.Call):
            func_name = self._get_call_name(node)
            if func_name and any(s in func_name for s in self.SOURCES):
                return f"Source: {func_name}()"
        return None

    def _check_sink(self, node) -> Optional[str]:
        """Check if node represents a dangerous sink"""
        func_name = self._get_call_name(node)
        if func_name and any(s in func_name for s in self.SINKS):
            return f"Sink: {func_name}()"
        return None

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

    def _get_attribute_name(self, node: ast.Attribute) -> str:
        """Extract attribute name"""
        if isinstance(node.value, ast.Name):
            return f"{node.value.id}.{node.attr}"
        return ""

    def _track_variable_usage(self, node, line: int, code: str):
        """Track usage of potentially tainted variables"""
        if isinstance(node, ast.Name):
            if node.id in self.variables:
                pass  # Variable is being used
        elif isinstance(node, ast.BinOp):
            # String concatenation
            self._track_variable_usage(node.left, line, code)
            self._track_variable_usage(node.right, line, code)
        elif isinstance(node, ast.JoinedStr):
            # f-string
            for value in node.values:
                self._track_variable_usage(value, line, code)

    def _get_tainted_vars(self, node) -> List[str]:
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

    def _build_flow(self, tainted_vars: List[str], sink_line: int, sink_info: str, sink_code: str) -> Optional[DataFlowPath]:
        """Build data flow from sources to sink"""
        steps = []

        # Add sink
        sink_step = DataFlowStep(
            file_path=self.file_path,
            line_number=sink_line,
            code=sink_code,
            variable="",
            description=sink_info,
            source_type="sink"
        )
        steps.append(sink_step)

        # Trace back sources
        for var in tainted_vars:
            if var in self.variables:
                for line, source, code in reversed(self.variables[var]):
                    if line < sink_line:
                        source_step = DataFlowStep(
                            file_path=self.file_path,
                            line_number=line,
                            code=code,
                            variable=var,
                            description=source,
                            source_type="source"
                        )
                        steps.insert(0, source_step)

        if len(steps) > 1:
            return DataFlowPath(
                source=steps[0],
                sink=steps[-1],
                intermediate_steps=steps[1:-1],
                is_tainted=True
            )

        return None

    def _get_line(self, line_num: int) -> str:
        """Get line from file content"""
        if 1 <= line_num <= len(self.lines):
            return self.lines[line_num - 1].strip()
        return ""

    def analyze(self) -> List[DataFlowPath]:
        """
        Analyze the file for data flows

        Returns:
            List of data flow paths
        """
        try:
            tree = ast.parse(self.content)
            self.visit(tree)
        except SyntaxError:
            pass

        return self.flows


def analyze_data_flow(file_path: str, content: str) -> List[DataFlowPath]:
    """
    Convenience function to analyze data flow in a file

    Args:
        file_path: Path to the file
        content: File content

    Returns:
        List of data flow paths
    """
    analyzer = DataFlowAnalyzer(file_path, content)
    return analyzer.analyze()

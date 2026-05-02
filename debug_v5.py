"""Debug script for v5.0 scanner"""
import ast
import sys
sys.path.insert(0, 'zerocyber_v4')

from context_analyzer import ContextAnalyzer

# Read the test file
with open('vuln_sample.py', 'r') as f:
    content = f.read()

tree = ast.parse(content)
analyzer = ContextAnalyzer('.')

# Walk and analyze all Call nodes
for node in ast.walk(tree):
    if isinstance(node, ast.Call):
        func_name = ''
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"
        
        if func_name in ['eval', 'exec', 'os.system', 'subprocess.run']:
            print(f"\n{'='*60}")
            print(f"Analyzing: {func_name} at line {node.lineno}")
            print(f"{'='*60}")
            result = analyzer.analyze_sink(node, 'vuln_sample.py', content, tree)
            print(f"is_vulnerable: {result.is_vulnerable}")
            print(f"should_report: {result.should_report}")
            print(f"risk_score: {result.risk_score}")
            print(f"skip_reason: {result.skip_reason}")
            if result.taint_analysis:
                print(f"taint: is_tainted={result.taint_analysis.is_tainted}, source={result.taint_analysis.source_type}, confidence={result.taint_analysis.confidence}")
            print(f"source_info: {result.source_info}")

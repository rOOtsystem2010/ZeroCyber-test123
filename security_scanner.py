#!/usr/bin/env python3
"""
وحدة الأمان الأساسية - محلل الثغرات والتهديدات
"""

import ast
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import logging

logger = logging.getLogger("ZeroCyber.Scanner")


class SecurityScanner:
    """محلل أمان متقدم يدمج أدوات متعددة"""
    
    def __init__(self, config):
        self.config = config
        self.findings = []
        
    def scan_file(self, file_path: str) -> List[Dict]:
        """تحليل ملف واحد باستخدام جميع الأدوات"""
        results = []
        
        # تحليل AST للثغرات الواضحة
        ast_results = self._analyze_ast(file_path)
        results.extend(ast_results)
        
        # تحليل Bandit إذا كان مفعلاً
        if self.config.enable_bandit:
            bandit_results = self._run_bandit(file_path)
            results.extend(bandit_results)
        
        # تحليل Semgrep إذا كان مفعلاً
        if self.config.enable_semgrep:
            semgrep_results = self._run_semgrep(file_path)
            results.extend(semgrep_results)
        
        # تحليل Safety إذا كان مفعلاً
        if self.config.enable_safety and file_path.endswith('.py'):
            safety_results = self._run_safety(file_path)
            results.extend(safety_results)
        
        return results
    
    def _analyze_ast(self, file_path: str) -> List[Dict]:
        """تحليل AST للكشف عن الثغرات الخطرة"""
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            tree = ast.parse(content)
            
            # قائمة الدوال الخطرة
            dangerous_functions = {
                'eval': {'severity': 'HIGH', 'cwe': 'CWE-94'},
                'exec': {'severity': 'HIGH', 'cwe': 'CWE-94'},
                'os.system': {'severity': 'CRITICAL', 'cwe': 'CWE-78'},
                'subprocess.call': {'severity': 'HIGH', 'cwe': 'CWE-78'},
                'pickle.loads': {'severity': 'CRITICAL', 'cwe': 'CWE-502'},
                'marshal.load': {'severity': 'CRITICAL', 'cwe': 'CWE-502'},
                'yaml.load': {'severity': 'HIGH', 'cwe': 'CWE-502'},
            }
            
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                        if func_name in dangerous_functions:
                            findings.append({
                                'type': 'Code Injection',
                                'severity': dangerous_functions[func_name]['severity'],
                                'cwe': dangerous_functions[func_name]['cwe'],
                                'line': node.lineno,
                                'file': file_path,
                                'description': f'استخدام دالة خطرة: {func_name}',
                                'evidence': f'Line {node.lineno}: {func_name}()'
                            })
                    
                    elif isinstance(node.func, ast.Attribute):
                        if isinstance(node.func.value, ast.Name):
                            full_name = f"{node.func.value.id}.{node.func.attr}"
                            if full_name in dangerous_functions:
                                findings.append({
                                    'type': 'Code Injection',
                                    'severity': dangerous_functions[full_name]['severity'],
                                    'cwe': dangerous_functions[full_name]['cwe'],
                                    'line': node.lineno,
                                    'file': file_path,
                                    'description': f'استخدام دالة خطرة: {full_name}',
                                    'evidence': f'Line {node.lineno}: {full_name}()'
                                })
        
        except Exception as e:
            logger.error(f"خطأ في تحليل AST للملف {file_path}: {e}")
        
        return findings
    
    def _run_bandit(self, file_path: str) -> List[Dict]:
        """تشغيل Bandit Security Scanner"""
        findings = []
        
        try:
            cmd = ['bandit', '-f', 'json', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.config.timeout)
            
            if result.returncode == 0 or result.returncode == 1:  # Bandit يرجع 1 عند وجود ثغرات
                import json
                data = json.loads(result.stdout)
                
                for issue in data.get('results', []):
                    findings.append({
                        'type': issue.get('test_name', 'Unknown'),
                        'severity': issue.get('issue_severity', 'MEDIUM'),
                        'cwe': issue.get('cwe_id', 'Unknown'),
                        'line': issue.get('line_number', 0),
                        'file': file_path,
                        'description': issue.get('issue_text', ''),
                        'evidence': issue.get('code', ''),
                        'tool': 'Bandit'
                    })
        
        except Exception as e:
            logger.error(f"خطأ في تشغيل Bandit على {file_path}: {e}")
        
        return findings
    
    def _run_semgrep(self, file_path: str) -> List[Dict]:
        """تشغيل Semgrep Static Analysis"""
        findings = []
        
        try:
            cmd = ['semgrep', '--config=auto', '--json', '--quiet', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.config.timeout)
            
            if result.returncode == 0:
                import json
                data = json.loads(result.stdout)
                
                for result in data.get('results', []):
                    findings.append({
                        'type': result.get('metadata', {}).get('rule_id', 'Unknown'),
                        'severity': result.get('metadata', {}).get('severity', 'MEDIUM'),
                        'cwe': result.get('metadata', {}).get('cwe', ['Unknown'])[0],
                        'line': result.get('start', {}).get('line', 0),
                        'file': file_path,
                        'description': result.get('message', ''),
                        'evidence': result.get('extra', {}).get('lines', ''),
                        'tool': 'Semgrep'
                    })
        
        except Exception as e:
            logger.error(f"خطأ في تشغيل Semgrep على {file_path}: {e}")
        
        return findings
    
    def _run_safety(self, file_path: str) -> List[Dict]:
        """تشغيل Safety للتحقق من الاعتماديات"""
        findings = []
        
        try:
            # Safety يعمل على مجلد كامل وليس ملف واحد
            cmd = ['safety', 'check', '--json', '--short-report']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.config.timeout)
            
            if result.returncode == 0 or result.returncode == 1:
                import json
                data = json.loads(result.stdout)
                
                for vuln in data:
                    findings.append({
                        'type': 'Dependency Vulnerability',
                        'severity': 'HIGH' if vuln.get('vulnerability_id', '').startswith('CVE') else 'MEDIUM',
                        'cwe': 'CWE-1104',
                        'line': 0,
                        'file': file_path,
                        'description': f"ثغرة في حزمة {vuln.get('package', '')}: {vuln.get('advisory', '')}",
                        'evidence': f"Package: {vuln.get('package', '')}, Version: {vuln.get('version', '')}",
                        'tool': 'Safety'
                    })
        
        except Exception as e:
            logger.error(f"خطأ في تشغيل Safety: {e}")
        
        return findings
    
    def scan_directory(self, directory: str) -> List[Dict]:
        """تحليل مجلد كامل"""
        all_findings = []
        files_scanned = 0
        
        try:
            for file_path in Path(directory).rglob('*.py'):
                if files_scanned >= self.config.max_files:
                    break
                
                # التحقق من حجم الملف
                if file_path.stat().st_size > self.config.max_file_size:
                    continue
                
                findings = self.scan_file(str(file_path))
                all_findings.extend(findings)
                files_scanned += 1
                
                if files_scanned % 50 == 0:
                    logger.info(f"تم تحليل {files_scanned} ملف...")
        
        except Exception as e:
            logger.error(f"خطأ في تحليل المجلد {directory}: {e}")
        
        logger.info(f"اكتمل تحليل {files_scanned} ملف، تم العثور على {len(all_findings)} ثغرة")
        return all_findings

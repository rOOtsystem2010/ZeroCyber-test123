#!/usr/bin/env python3
"""
وحدة إنشاء التقارير - توليد تقارير أمنية مفصلة
"""

import json
from datetime import datetime
from typing import List, Dict, Any
from pathlib import Path
import logging

logger = logging.getLogger("ZeroCyber.Reporter")


class ReportGenerator:
    """منشئ التقارير الأمنية"""
    
    def __init__(self, config):
        self.config = config
        self.owasp_mapping = {
            "SQL Injection": ("A03:2021", "Injection", "CWE-89"),
            "XSS": ("A03:2021", "Injection", "CWE-79"),
            "Command Injection": ("A03:2021", "Injection", "CWE-78"),
            "Path Traversal": ("A01:2021", "Broken Access Control", "CWE-22"),
            "SSRF": ("A10:2021", "SSRF", "CWE-918"),
            "Code Injection": ("A03:2021", "Injection", "CWE-94"),
            "Insecure Deserialization": ("A08:2021", "Software and Data Integrity Failures", "CWE-502"),
        }
        
        self.mitre_mapping = {
            "SQL Injection": ("T1190", "Exploit Public-Facing App", "Initial Access", "CRITICAL"),
            "XSS": ("T1189", "Drive-by Compromise", "Initial Access", "HIGH"),
            "Command Injection": ("T1059", "Command Scripting Interpreter", "Execution", "CRITICAL"),
            "Path Traversal": ("T1005", "Data from Local System", "Collection", "HIGH"),
            "SSRF": ("T1046", "Network Service Discovery", "Discovery", "CRITICAL"),
            "Code Injection": ("T1059", "Command Scripting Interpreter", "Execution", "CRITICAL"),
            "Insecure Deserialization": ("T1055", "Process Injection", "Execution", "CRITICAL"),
        }
    
    def generate_html_report(self, findings: List[Dict], scan_info: Dict) -> str:
        """إنشاء تقرير HTML مفصل"""
        
        # إحصائيات
        total_findings = len(findings)
        critical_count = len([f for f in findings if f.get('severity') == 'CRITICAL'])
        high_count = len([f for f in findings if f.get('severity') == 'HIGH'])
        medium_count = len([f for f in findings if f.get('severity') == 'MEDIUM'])
        low_count = len([f for f in findings if f.get('severity') == 'LOW'])
        
        html_template = f"""
<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تقرير أمني ZeroCyber</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ text-align: center; border-bottom: 3px solid #007bff; padding-bottom: 20px; margin-bottom: 30px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; text-align: center; }}
        .critical {{ background: linear-gradient(135deg, #f93b1d 0%, #ea1e63 100%); }}
        .high {{ background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%); }}
        .medium {{ background: linear-gradient(135deg, #feca57 0%, #ff9ff3 100%); }}
        .low {{ background: linear-gradient(135deg, #48dbfb 0%, #0abde3 100%); }}
        .finding {{ border: 1px solid #ddd; margin: 15px 0; padding: 20px; border-radius: 8px; background: #fafafa; }}
        .finding-header {{ font-weight: bold; font-size: 18px; margin-bottom: 10px; }}
        .critical-border {{ border-right: 5px solid #dc3545; }}
        .high-border {{ border-right: 5px solid #fd7e14; }}
        .medium-border {{ border-right: 5px solid #ffc107; }}
        .low-border {{ border-right: 5px solid #28a745; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; color: white; font-size: 12px; margin-left: 10px; }}
        .cwe-badge {{ background: #6c757d; }}
        .mitre-badge {{ background: #17a2b8; }}
        .evidence {{ background: #f8f9fa; padding: 10px; border-radius: 5px; margin-top: 10px; font-family: monospace; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: right; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #007bff; color: white; }}
        .footer {{ text-align: center; margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ تقرير أمني شامل</h1>
            <h2>منصة ZeroCyber للأمان السيبراني</h2>
            <p>تاريخ التقرير: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <h3>{total_findings}</h3>
                <p>إجمالي الثغرات</p>
            </div>
            <div class="stat-card critical">
                <h3>{critical_count}</h3>
                <p>ثغرات حرجة</p>
            </div>
            <div class="stat-card high">
                <h3>{high_count}</h3>
                <p>ثغرات عالية</p>
            </div>
            <div class="stat-card medium">
                <h3>{medium_count}</h3>
                <p>ثغرات متوسطة</p>
            </div>
            <div class="stat-card low">
                <h3>{low_count}</h3>
                <p>ثغرات منخفضة</p>
            </div>
        </div>
        
        <h2>📊 ملخص الفحص</h2>
        <table>
            <tr>
                <th>المسار المفحوص</th>
                <td>{scan_info.get('path', 'N/A')}</td>
            </tr>
            <tr>
                <th>عدد الملفات</th>
                <td>{scan_info.get('files_scanned', 0)}</td>
            </tr>
            <tr>
                <th>المدة الزمنية</th>
                <td>{scan_info.get('duration', 'N/A')}</td>
            </tr>
            <tr>
                <th>الأدوات المستخدمة</th>
                <td>{', '.join(scan_info.get('tools_used', []))}</td>
            </tr>
        </table>
        
        <h2>🔍 التفاصيل الكاملة للثغرات</h2>
        {self._generate_findings_html(findings)}
        
        <div class="footer">
            <p>تم إنشاء هذا التقرير بواسطة منصة ZeroCyber v2.0</p>
            <p>🔐 أمانك أولويتنا - 100% بدون اتصال بالإنترنت</p>
        </div>
    </div>
</body>
</html>
        """
        
        return html_template
    
    def _generate_findings_html(self, findings: List[Dict]) -> str:
        """إنشاء HTML لقائمة الثغرات"""
        if not findings:
            return '<div class="finding"><p>✅ لم يتم العثور على أي ثغرات أمنية!</p></div>'
        
        findings_html = ""
        for finding in findings:
            severity = finding.get('severity', 'MEDIUM')
            border_class = f"{severity.lower()}-border"
            
            # الحصول على معلومات OWASP و MITRE
            vuln_type = finding.get('type', 'Unknown')
            owasp_info = self.owasp_mapping.get(vuln_type, ("", "", ""))
            mitre_info = self.mitre_mapping.get(vuln_type, ("", "", ""))
            
            findings_html += f"""
            <div class="finding {border_class}">
                <div class="finding-header">
                    {vuln_type}
                    <span class="badge" style="background-color: {self._get_severity_color(severity)}">{severity}</span>
                    {owasp_info[0] and f'<span class="badge cwe-badge">{owasp_info[0]}</span>'}
                    {mitre_info[0] and f'<span class="badge mitre-badge">{mitre_info[0]}</span>'}
                </div>
                <p><strong>الوصف:</strong> {finding.get('description', 'N/A')}</p>
                <p><strong>الملف:</strong> {finding.get('file', 'N/A')}</p>
                <p><strong>السطر:</strong> {finding.get('line', 'N/A')}</p>
                {finding.get('cwe') and f'<p><strong>CWE:</strong> {finding.get("cwe")}</p>'}
                {finding.get('tool') and f'<p><strong>الأداة:</strong> {finding.get("tool")}</p>'}
                {finding.get('evidence') and f'<div class="evidence"><strong>الدليل:</strong><br>{finding.get("evidence")}</div>'}
            </div>
            """
        
        return findings_html
    
    def _get_severity_color(self, severity: str) -> str:
        """الحصول على لون حسب الخطورة"""
        colors = {
            'CRITICAL': '#dc3545',
            'HIGH': '#fd7e14',
            'MEDIUM': '#ffc107',
            'LOW': '#28a745'
        }
        return colors.get(severity, '#6c757d')
    
    def generate_json_report(self, findings: List[Dict], scan_info: Dict) -> str:
        """إنشاء تقرير JSON"""
        report = {
            'scan_info': {
                'timestamp': datetime.now().isoformat(),
                'path': scan_info.get('path'),
                'files_scanned': scan_info.get('files_scanned', 0),
                'duration': scan_info.get('duration'),
                'tools_used': scan_info.get('tools_used', [])
            },
            'summary': {
                'total_findings': len(findings),
                'critical': len([f for f in findings if f.get('severity') == 'CRITICAL']),
                'high': len([f for f in findings if f.get('severity') == 'HIGH']),
                'medium': len([f for f in findings if f.get('severity') == 'MEDIUM']),
                'low': len([f for f in findings if f.get('severity') == 'LOW'])
            },
            'findings': findings
        }
        
        return json.dumps(report, indent=2, ensure_ascii=False)
    
    def save_report(self, findings: List[Dict], scan_info: Dict, output_path: str = None) -> str:
        """حفظ التقرير إلى ملف"""
        if not output_path:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_path = f"zerocyber_report_{timestamp}.html"
        
        if self.config.output_format == 'html':
            content = self.generate_html_report(findings, scan_info)
        else:
            content = self.generate_json_report(findings, scan_info)
            if not output_path.endswith('.json'):
                output_path = output_path.replace('.html', '.json')
        
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(content)
            
            logger.info(f"تم حفظ التقرير في: {output_path}")
            return output_path
        
        except Exception as e:
            logger.error(f"خطأ في حفظ التقرير: {e}")
            return None

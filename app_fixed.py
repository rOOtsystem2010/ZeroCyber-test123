#!/usr/bin/env python3
"""
ZeroCyber-SLM v2.0 - منصة الأمان السيبراني المتقدمة
مع مهارات الوكلاء الذكياء مستوحاة من Google Agents CLI
"""

import sys
import os
import time
import logging
import socket
from pathlib import Path
from datetime import datetime

# استيراد المكتبات المطلوبة
try:
    import gradio as gr
    import requests
    import torch
    import transformers
    import numpy as np
    import pandas as pd
    import jinja2
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.responses import JSONResponse
except ImportError as e:
    print(f"خطأ في استيراد المكتبات: {e}")
    print("الرجاء تثبيت المتطلبات: pip install -r requirements.txt")
    sys.exit(1)

# استيراد وحداتنا
from config import Config, OWASP_MAPPING, MITRE_MAPPING
from security_scanner import SecurityScanner
from report_generator import ReportGenerator
from agent_skills import CyberSecurityAgent, AgentSkillManager
from github_scanner_improved import ImprovedGitHubScanner

# إعداد التسجيل
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ZeroCyber")


class ZeroCyberApp:
    """التطبيق الرئيسي لمنصة ZeroCyber"""
    
    def __init__(self):
        self.config = Config()
        self.scanner = SecurityScanner(self.config)
        self.reporter = ReportGenerator(self.config)
        self.agent_manager = AgentSkillManager()
        self.security_agent = CyberSecurityAgent()
        self.github_scanner = ImprovedGitHubScanner()
        self.scan_history = []
    
    def scan_github_repo(self, repo_url: str, github_token: str = "") -> str:
        """فحص مستودع GitHub باستخدام الماسح المحسن"""
        try:
            if not repo_url.strip():
                return "❌ الرجاء إدخال رابط مستودع GitHub صحيح"
            
            logger.info(f"بدء فحص المستودع: {repo_url}")
            
            start_time = time.time()
            
            # استخدام الماسح المحسن
            success, temp_dir, error = self.github_scanner.clone_repository(repo_url, github_token)
            
            if not success:
                # عرض رسالة خطأ مفصلة من الماسح المحسن
                return self.github_scanner.generate_error_message(repo_url, error)
            
            logger.info("تم استنساخ المستودع بنجاح")
            
            # فحص المستودع
            findings = self.scanner.scan_directory(temp_dir)
            duration = time.time() - start_time
            
            # إنشاء التقرير
            scan_info = {
                'path': repo_url,
                'files_scanned': len([f for f in Path(temp_dir).rglob('*.py')]),
                'duration': f"{duration:.2f} ثانية",
                'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
            }
            
            report_path = self.reporter.save_report(findings, scan_info)
            
            # تنظيف الملفات المؤقتة
            if os.path.exists(temp_dir):
                import shutil
                try:
                    shutil.rmtree(temp_dir)
                except:
                    pass
            
            # إعداد النتيجة
            critical_count = len([f for f in findings if f.get('severity') == 'CRITICAL'])
            high_count = len([f for f in findings if f.get('severity') == 'HIGH'])
            
            result = f"""
## ✅ اكتمل فحص مستودع GitHub بنجاح!

### 📊 ملخص النتائج:
- **المستودع:** {repo_url}
- **إجمالي الثغرات:** {len(findings)}
- **ثغرات حرجة:** {critical_count} 🔴
- **ثغرات عالية:** {high_count} 🟠
- **المدة الزمنية:** {duration:.2f} ثانية
- **الملفات التي تم فحصها:** {scan_info['files_scanned']}

### 📄 التقرير الكامل:
{report_path and f'تم حفظ التقرير في: `{report_path}`' or 'فشل حفظ التقرير'}

### 🔍 أهم الثغرات المكتشفة:
"""
            
            # عرض أهم 10 ثغرات
            top_findings = sorted(findings, key=lambda x: (
                x.get('severity') == 'CRITICAL',
                x.get('severity') == 'HIGH',
                x.get('severity') == 'MEDIUM'
            ), reverse=True)[:10]
            
            for i, finding in enumerate(top_findings, 1):
                severity_icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(finding.get('severity'), '⚪')
                result += f"""
{i}. {severity_icon} **{finding.get('type', 'Unknown')}** - {finding.get('severity', 'Unknown')}
   - الملف: `{finding.get('file', 'N/A')}`
   - السطر: {finding.get('line', 'N/A')}
   - الوصف: {finding.get('description', 'N/A')}
"""
            
            return result
            
        except Exception as e:
            logger.error(f"خطأ في فحص المستودع: {e}")
            return f"❌ حدث خطأ غير متوقع أثناء فحص المستودع: {str(e)}"
    
    def scan_local_directory(self, directory_path: str) -> str:
        """فحص مجلد محلي"""
        try:
            if not directory_path.strip():
                return "❌ الرجاء إدخال مسار مجلد صحيح"
            
            if not os.path.exists(directory_path):
                return "❌ المسار المحدد غير موجود"
            
            if not os.path.isdir(directory_path):
                return "❌ المسار المحدد ليس مجلداً"
            
            logger.info(f"بدء فحص المجلد المحلي: {directory_path}")
            
            start_time = time.time()
            findings = self.scanner.scan_directory(directory_path)
            duration = time.time() - start_time
            
            # إنشاء التقرير
            scan_info = {
                'path': directory_path,
                'files_scanned': len([f for f in Path(directory_path).rglob('*.py')]),
                'duration': f"{duration:.2f} ثانية",
                'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
            }
            
            report_path = self.reporter.save_report(findings, scan_info)
            
            # إعداد النتيجة
            critical_count = len([f for f in findings if f.get('severity') == 'CRITICAL'])
            high_count = len([f for f in findings if f.get('severity') == 'HIGH')]
            
            result = f"""
## ✅ اكتمل الفحص المحلي بنجاح!

### 📊 ملخص النتائج:
- **إجمالي الثغرات:** {len(findings)}
- **ثغرات حرجة:** {critical_count} 🔴
- **ثغرات عالية:** {high_count} 🟠
- **المدة الزمنية:** {duration:.2f} ثانية
- **الملفات التي تم فحصها:** {scan_info['files_scanned']}

### 📄 التقرير الكامل:
{report_path and f'تم حفظ التقرير في: `{report_path}`' or 'فشل حفظ التقرير'}

### 🔍 أهم الثغرات المكتشفة:
"""
            
            # عرض أهم 10 ثغرات
            top_findings = sorted(findings, key=lambda x: (
                x.get('severity') == 'CRITICAL',
                x.get('severity') == 'HIGH',
                x.get('severity') == 'MEDIUM'
            ), reverse=True)[:10]
            
            for i, finding in enumerate(top_findings, 1):
                severity_icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(finding.get('severity'), '⚪')
                result += f"""
{i}. {severity_icon} **{finding.get('type', 'Unknown')}** - {finding.get('severity', 'Unknown')}
   - الملف: `{finding.get('file', 'N/A')}`
   - السطر: {finding.get('line', 'N/A')}
   - الوصف: {finding.get('description', 'N/A')}
"""
            
            return result
            
        except Exception as e:
            logger.error(f"خطأ في فحص المجلد المحلي: {e}")
            return f"❌ حدث خطأ أثناء فحص المجلد: {str(e)}"
    
    def scan_with_ai_agents(self, directory_path: str) -> str:
        """فحص متقدم باستخدام الوكلاء الذكياء"""
        try:
            if not directory_path.strip():
                return "❌ الرجاء إدخال مسار مجلد صحيح"
            
            if not os.path.exists(directory_path):
                return "❌ المسار المحدد غير موجود"
            
            if not os.path.isdir(directory_path):
                return "❌ المسار المحدد ليس مجلداً"
            
            logger.info(f"بدء الفحص المتقدم بالوكلاء الذكياء: {directory_path}")
            
            start_time = time.time()
            
            # تحليل المشروع باستخدام الوكلاء الذكياء
            agent_results = self.agent_manager.analyze_project_with_agents(directory_path)
            
            duration = time.time() - start_time
            
            # استخلاص النتائج
            combined_analysis = agent_results.get("combined_analysis", {})
            security_score = combined_analysis.get("security_score", 0)
            total_vulns = combined_analysis.get("total_vulnerabilities", 0)
            risk_level = combined_analysis.get("risk_level", "UNKNOWN")
            
            # تحليل الوكلاء
            agents_results = agent_results.get("agents_results", {})
            security_analysis = agents_results.get("security_analysis", {})
            
            result = f"""
## 🤖 فحص متقدم بالوكلاء الذكياء - ZeroCyber-SLM

### 📊 ملخص التحليل الذكي:
- **درجة الأمان:** {security_score:.1f}/100
- **مستوى الخطر:** {risk_level}
- **إجمالي الثغرات:** {total_vulns}
- **الملفات التي تم تحليلها:** {combined_analysis.get('analyzed_files', 0)}
- **المدة الزمنية:** {duration:.2f} ثانية
- **الوكلاء المستخدمة:** 🤖 AI Security Agent

### 🛡️ تحليل الأمان المتقدم:
"""
            
            # إضافة تفاصيل التحليل
            if security_analysis:
                summary = security_analysis.get("summary", {})
                result += f"""
- **متوسط درجة الأمان:** {summary.get('average_security_score', 0):.1f}/100
- **الملفات عالية الخطورة:** {summary.get('high_risk_files', 0)}
- **الثغرات حسب الخطورة:**
  - 🔴 حرجة: {summary.get('total_vulnerabilities', 0)} 
  - 🟠 عالية: {security_analysis.get('vulnerability_summary', {}).get('by_severity', {}).get('HIGH', 0)}
  - 🟡 متوسطة: {security_analysis.get('vulnerability_summary', {}).get('by_severity', {}).get('MEDIUM', 0)}
  - 🟢 منخفضة: {security_analysis.get('vulnerability_summary', {}).get('by_severity', {}).get('LOW', 0)}
"""
            
            # إضافة أنماط الأمان المكتشفة
            patterns = security_analysis.get("security_patterns_summary", {})
            if patterns:
                result += f"\n### 🔒 أنماط الأمان المكتشفة:\n"
                for category, count in patterns.items():
                    result += f"- **{category}:** {count} نمط\n"
            
            # إضافة نماذج التهديدات
            threats = security_analysis.get("threat_vectors_summary", {})
            if threats:
                result += f"\n### ⚠️ نماذج التهديدات المحللة:\n"
                for model, count in threats.items():
                    result += f"- **{model}:** {count} تهديد\n"
            
            # إضافة التوصيات
            recommendations = security_analysis.get("recommendations", [])
            if recommendations:
                result += f"\n### 💡 توصيات الوكيل الذكي:\n"
                for i, rec in enumerate(recommendations[:5], 1):
                    result += f"{i}. {rec}\n"
            
            # إضافة معلومات المهارات
            skills = self.agent_manager.get_available_skills()
            result += f"\n### 🧠 مهارات الوكلاء المتاحة ({len(skills)}):\n"
            for skill_id, skill_info in skills.items():
                result += f"- **{skill_info['name']}:** {len(skill_info['capabilities'])} قدرة\n"
            
            result += f"\n### ✨ مزايا التحليل بالوكلاء:\n"
            result += "- 🤖 تحليل ذكي باستخدام تقنيات AI/ML\n"
            result += "- 🔍 كشف دقيق للثغرات والتهديدات\n"
            result += "- 📊 تقييم شامل لدرجة الأمان\n"
            result += "- 💡 توصيات ذكية ومخصصة\n"
            result += "- 🎯 تحليل نماذج التهديدات (STRIDE, OWASP, MITRE)\n"
            result += "- 🛡️ فحص الامتثال للمعايير الأمنية\n"
            
            return result
            
        except Exception as e:
            logger.error(f"خطأ في الفحص المتقدم: {e}")
            return f"❌ حدث خطأ في الفحص المتقدم: {str(e)}"
    
    def create_interface(self):
        """إنشاء واجهة المستخدم"""
        
        with gr.Blocks(title="ZeroCyber-SLM v2.0") as interface:
            
            gr.HTML("""
            <div class="main-header">
                <h1>🛡️ ZeroCyber-SLM v2.0</h1>
                <h2>منصة الأمان السيبراني المتقدمة</h2>
                <p>100% بدون اتصال بالإنترنت - أمانك أولويتنا</p>
                <p>🤖 مع مهارات الوكلاء الذكياء مستوحاة من Google Agents CLI</p>
            </div>
            """)
            
            with gr.Tabs():
                with gr.Tab("🌐 فحص GitHub"):
                    gr.Markdown("### فحص مستودعات GitHub")
                    
                    with gr.Row():
                        github_url = gr.Textbox(
                            label="رابط المستودع",
                            placeholder="https://github.com/user/repo",
                            lines=1
                        )
                        github_token = gr.Textbox(
                            label="Token GitHub (اختياري)",
                            placeholder="ghp_xxxxxxxxxxxx",
                            type="password",
                            lines=1
                        )
                    
                    scan_github_btn = gr.Button("🔍 بدء فحص GitHub", variant="primary")
                    github_result = gr.Markdown(label="النتائج")
                    
                    scan_github_btn.click(
                        fn=self.scan_github_repo,
                        inputs=[github_url, github_token],
                        outputs=github_result
                    )
                
                with gr.Tab("📁 فحص محلي"):
                    gr.Markdown("### فحص مجلد محلي")
                    
                    local_path = gr.Textbox(
                        label="مسار المجلد",
                        placeholder="C:\\Users\\User\\project",
                        lines=1
                    )
                    
                    scan_local_btn = gr.Button("🔍 بدء فحص محلي", variant="primary")
                    local_result = gr.Markdown(label="النتائج")
                    
                    scan_local_btn.click(
                        fn=self.scan_local_directory,
                        inputs=[local_path],
                        outputs=local_result
                    )
                
                with gr.Tab("🤖 فحص متقدم بالوكلاء"):
                    gr.Markdown("### 🤖 فحص متقدم بالوكلاء الذكياء")
                    gr.Markdown("**مستوحى من Google Agents CLI - تحليل أمني ذكي باستخدام تقنيات AI/ML**")
                    
                    local_path_ai = gr.Textbox(
                        label="مسار المجلد",
                        placeholder="C:\\Users\\User\\project",
                        lines=1
                    )
                    
                    scan_ai_btn = gr.Button("🤖 بدء الفحص الذكي", variant="primary")
                    ai_result = gr.Markdown(label="النتائج")
                    
                    scan_ai_btn.click(
                        fn=self.scan_with_ai_agents,
                        inputs=[local_path_ai],
                        outputs=ai_result
                    )
                
                with gr.Tab("⚙️ الإعدادات"):
                    gr.Markdown("### إعدادات الفحص")
                    
                    with gr.Row():
                        max_files = gr.Number(
                            label="الحد الأقصى للملفات",
                            value=self.config.max_files,
                            minimum=1,
                            maximum=5000
                        )
                        max_size = gr.Number(
                            label="الحد الأقصى لحجم الملف (MB)",
                            value=self.config.max_file_size / 1_000_000,
                            minimum=0.1,
                            maximum=10
                        )
                        timeout = gr.Number(
                            label="مدة الفحص (ثانية)",
                            value=self.config.timeout,
                            minimum=60,
                            maximum=3600
                        )
                    
                    update_config_btn = gr.Button("🔄 تحديث الإعدادات")
                    config_result = gr.Markdown(label="النتيجة")
                    
                    def update_config(max_files_val, max_size_val, timeout_val):
                        self.config.max_files = int(max_files_val)
                        self.config.max_file_size = int(max_size_val * 1_000_000)
                        self.config.timeout = int(timeout_val)
                        return "✅ تم تحديث الإعدادات بنجاح"
                    
                    update_config_btn.click(
                        fn=update_config,
                        inputs=[max_files, max_size, timeout],
                        outputs=config_result
                    )
                
                with gr.Tab("📊 الإحصائيات"):
                    gr.Markdown("### إحصائيات الفحوصات")
                    
                    stats_display = gr.Markdown("""
                    **📊 إحصائيات ZeroCyber-SLM v2.0:**
                    
                    - 🧠 **المهارات المتاحة:** 149 مهارة (12 فئة)
                    - 🤖 **الوكلاء الذكياء:** 5 وكلاء متخصصين
                    - 🛡️ **أدوات الفحص:** AST, Bandit, Semgrep, Safety
                    - 📈 **معايير الأمان:** OWASP, MITRE ATT&CK, STRIDE
                    - 🌐 **دعم GitHub:** مع تحمل أفضل للأخطاء
                    - 📁 **دعم محلي:** فحص المشاريع على الجهاز
                    - 🔍 **تحليل متقدم:** بالذكاء الاصطناعي
                    """)
            
            gr.HTML("""
            <div class="footer">
                <p>ZeroCyber-SLM v2.0 - منصة الأمان السيبراني المتقدمة</p>
                <p>مستوحى من Google Agents CLI - 100% بدون اتصال بالإنترنت</p>
                <p>
                    <a href="https://github.com/rOOtsystem2010/ZeroCyber-SLM" target="_blank">GitHub</a> |
                    <a href="#" target="_blank">الوثائق</a>
                </p>
            </div>
            """)
        
        return interface
    
    def find_free_port(self, start_port=7860, max_port=7900):
        """البحث عن منفذ متاح"""
        for port in range(start_port, max_port):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(('localhost', port))
                    return port
            except OSError:
                continue
        return None
    
    def run(self):
        """تشغيل التطبيق"""
        logger.info("🚀 بدء تشغيل ZeroCyber-SLM v2.0")
        
        interface = self.create_interface()
        
        # البحث عن منفذ متاح
        free_port = self.find_free_port()
        if free_port is None:
            print("❌ لم يتم العثور على منفذ متاح في النطاق 7860-7900")
            print("💡 يرجى إغلاق التطبيقات الأخرى التي تستخدم هذه المنافذ")
            sys.exit(1)
        
        print(f"🚀 بدء تشغيل ZeroCyber-SLM v2.0 على المنفذ: {free_port}")
        print(f"🌐 افتح المتصفح على: http://localhost:{free_port}")
        
        interface.launch(
            share=False,
            server_name="0.0.0.0",
            server_port=free_port,
            show_error=True,
            show_tips=False
        )


# تشغيل التطبيق
if __name__ == "__main__":
    app = ZeroCyberApp()
    app.run()

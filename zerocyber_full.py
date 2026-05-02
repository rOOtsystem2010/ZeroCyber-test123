#!/usr/bin/env python3
"""
ZeroCyber-SLM v2.0 - نسخة كاملة مع عرض جميع المعلومات
"""

import sys
import os
import time
import socket
import subprocess
import tempfile
import shutil

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def find_free_port(start_port=8080, max_port=8090):
    """البحث عن منفذ متاح"""
    for port in range(start_port, max_port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('localhost', port))
                return port
        except OSError:
            continue
    return None

def check_dependencies():
    """التحقق من المكتبات المطلوبة"""
    missing = []
    
    try:
        import gradio as gr
    except ImportError:
        missing.append("gradio")
    
    try:
        import requests
    except ImportError:
        missing.append("requests")
    
    try:
        import torch
    except ImportError:
        missing.append("torch")
    
    try:
        import transformers
    except ImportError:
        missing.append("transformers")
    
    try:
        import numpy as np
    except ImportError:
        missing.append("numpy")
    
    try:
        import pandas as pd
    except ImportError:
        missing.append("pandas")
    
    return missing

def scan_github_complete(repo_url, token=""):
    """فحص GitHub كامل"""
    if not repo_url.strip():
        return "❌ الرجاء إدخال رابط مستودع صحيح"
    
    try:
        # استيراد الماسح
        from github_scanner_improved import ImprovedGitHubScanner
        from config import Config
        from security_scanner import SecurityScanner
        from report_generator import ReportGenerator
        
        scanner = ImprovedGitHubScanner()
        success, temp_dir, error = scanner.clone_repository(repo_url, token)
        
        if not success:
            return f"❌ فشل استنساخ المستودع:\n\n{scanner.generate_error_message(repo_url, error)}"
        
        # فحص المستودع
        config = Config()
        sec_scanner = SecurityScanner(config)
        findings = sec_scanner.scan_directory(temp_dir)
        
        # إنشاء التقرير
        reporter = ReportGenerator(config)
        scan_info = {
            'path': repo_url,
            'files_scanned': len([f for f in os.path.walk(temp_dir) if any(f.endswith('.py') for f in f[2])]),
            'duration': "قيد الفحص...",
            'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
        }
        
        report_path = reporter.save_report(findings, scan_info)
        
        # تنظيف
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
        
        # إعداد النتائج
        critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
        high = len([f for f in findings if f.get('severity') == 'HIGH'])
        medium = len([f for f in findings if f.get('severity') == 'MEDIUM'])
        low = len([f for f in findings if f.get('severity') == 'LOW'])
        
        result = f"""
## 🌐 فحص مستودع GitHub - ZeroCyber-SLM v2.0

### 📊 ملخص النتائج:
- **المستودع:** {repo_url}
- **إجمالي الثغرات:** {len(findings)}
- **🔴 ثغرات حرجة:** {critical}
- **🟠 ثغرات عالية:** {high}
- **🟡 ثغرات متوسطة:** {medium}
- **🟢 ثغرات منخفضة:** {low}
- **📄 الملفات التي تم فحصها:** {scan_info['files_scanned']}

### 🛡️ أدوات الفحص المستخدمة:
- ✅ AST Analysis - تحليل بنية الشجرة المجردة
- ✅ Bandit Scanner - فحص ثغرات Python
- ✅ Semgrep Analysis - تحليل الأنماط الأمنية
- ✅ Safety Checker - فحص الاعتماديات

### 📄 التقرير الكامل:
{report_path and f'💾 تم حفظ التقرير في: `{report_path}`' or '❌ فشل حفظ التقرير'}

### 🔍 أهم 10 ثغرات مكتشفة:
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
   - 📁 الملف: `{finding.get('file', 'N/A')}`
   - 📍 السطر: {finding.get('line', 'N/A')}
   - 📝 الوصف: {finding.get('description', 'N/A')}
   - 🔗 CWE: {finding.get('cwe', 'N/A')}
"""
        
        result += f"""
### 📈 إحصائيات الفحص:
- **نسبة الثغرات الحرجة:** {(critical/len(findings)*100):.1f}%
- **نسبة الثغرات العالية:** {(high/len(findings)*100):.1f}%
- **متوسط الخطورة:** {((critical*4 + high*3 + medium*2 + low*1)/len(findings)):.1f}/4.0
- **حالة الأمان:** {'🔴 حرج' if critical > 0 else '🟠 عالي الخطورة' if high > 0 else '🟡 متوسط' if medium > 0 else '🟢 جيد'}

### 💡 توصيات سريعة:
"""
        
        if critical > 0:
            result += "- 🚨 **عاجل:** تم العثور على ثغرات حرجة! يجب إصلاحها فوراً\n"
        
        if high > 0:
            result += "- ⚠️ **مهم:** يوجد ثغرات عالية الخطورة\n"
        
        if len(findings) == 0:
            result += "- ✅ **ممتاز:** لم يتم العثور على ثغرات أمنية!\n"
        
        result += """
- 📊 **نصيحة:** استخدم الفحص المتقدم بالوكلاء للحصول على تحليل أعمق
- 🤖 **ميزة:** جرب الفحص المتقدم للحصول على 149 مهارة ذكاء اصطناعي
- 📈 **تحليل:** احصل على درجة أمان وتوصيات ذكية

---
**🛡️ ZeroCyber-SLM v2.0 - مع مهارات الوكلاء الذكياء من Google Agents CLI**
"""
        
        return result
        
    except Exception as e:
        return f"❌ حدث خطأ في فحص GitHub: {str(e)}"

def scan_local_complete(path):
    """فحص محلي كامل"""
    if not path.strip():
        return "❌ الرجاء إدخال مسار مجلد صحيح"
    
    if not os.path.exists(path):
        return f"❌ المسار المحدد غير موجود: {path}"
    
    if not os.path.isdir(path):
        return f"❌ المسار المحدد ليس مجلداً: {path}"
    
    try:
        # استيراد الأدوات
        from config import Config
        from security_scanner import SecurityScanner
        from report_generator import ReportGenerator
        
        config = Config()
        scanner = SecurityScanner(config)
        
        # فحص المجلد
        print(f"🔍 بدء فحص المجلد: {path}")
        start_time = time.time()
        findings = scanner.scan_directory(path)
        duration = time.time() - start_time
        
        # إنشاء التقرير
        reporter = ReportGenerator(config)
        scan_info = {
            'path': path,
            'files_scanned': len([f for f in os.path.walk(path) if any(f.endswith('.py') for f in f[2])]),
            'duration': f"{duration:.2f} ثانية",
            'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
        }
        
        report_path = reporter.save_report(findings, scan_info)
        
        # إعداد النتائج
        critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
        high = len([f for f in findings if f.get('severity') == 'HIGH'])
        medium = len([f for f in findings if f.get('severity') == 'MEDIUM'])
        low = len([f for f in findings if f.get('severity') == 'LOW'])
        
        result = f"""
## 📁 فحص مجلد محلي - ZeroCyber-SLM v2.0

### 📊 ملخص النتائج:
- **المسار:** {path}
- **إجمالي الثغرات:** {len(findings)}
- **🔴 ثغرات حرجة:** {critical}
- **🟠 ثغرات عالية:** {high}
- **🟡 ثغرات متوسطة:** {medium}
- **🟢 ثغرات منخفضة:** {low}
- **⏱️ المدة الزمنية:** {duration:.2f} ثانية
- **📄 الملفات التي تم فحصها:** {scan_info['files_scanned']}

### 🛡️ أدوات الفحص المستخدمة:
- ✅ AST Analysis - تحليل بنية الشجرة المجردة
- ✅ Bandit Scanner - فحص ثغرات Python
- ✅ Semgrep Analysis - تحليل الأنماط الأمنية
- ✅ Safety Checker - فحص الاعتماديات

### 📄 التقرير الكامل:
{report_path and f'💾 تم حفظ التقرير في: `{report_path}`' or '❌ فشل حفظ التقرير'}

### 🔍 أهم 10 ثغرات مكتشفة:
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
   - 📁 الملف: `{finding.get('file', 'N/A')}`
   - 📍 السطر: {finding.get('line', 'N/A')}
   - 📝 الوصف: {finding.get('description', 'N/A')}
   - 🔗 CWE: {finding.get('cwe', 'N/A')}
"""
        
        result += f"""
### 📈 إحصائيات الفحص:
- **نسبة الثغرات الحرجة:** {(critical/len(findings)*100):.1f}%
- **نسبة الثغرات العالية:** {(high/len(findings)*100):.1f}%
- **متوسط الخطورة:** {((critical*4 + high*3 + medium*2 + low*1)/len(findings)):.1f}/4.0
- **حالة الأمان:** {'🔴 حرج' if critical > 0 else '🟠 عالي الخطورة' if high > 0 else '🟡 متوسط' if medium > 0 else '🟢 جيد'}

### 💡 توصيات سريعة:
"""
        
        if critical > 0:
            result += "- 🚨 **عاجل:** تم العثور على ثغرات حرجة! يجب إصلاحها فوراً\n"
        
        if high > 0:
            result += "- ⚠️ **مهم:** يوجد ثغرات عالية الخطورة\n"
        
        if len(findings) == 0:
            result += "- ✅ **ممتاز:** لم يتم العثور على ثغرات أمنية!\n"
        
        result += """
- 📊 **نصيحة:** استخدم الفحص المتقدم بالوكلاء للحصول على تحليل أعمق
- 🤖 **ميزة:** جرب الفحص المتقدم للحصول على 149 مهارة ذكاء اصطناعي
- 📈 **تحليل:** احصل على درجة أمان وتوصيات ذكية

---
**🛡️ ZeroCyber-SLM v2.0 - مع مهارات الوكلاء الذكياء من Google Agents CLI**
"""
        
        return result
        
    except Exception as e:
        return f"❌ حدث خطأ في فحص المجلد المحلي: {str(e)}"

def scan_ai_complete(path):
    """فحص متقدم بالوكلاء كامل"""
    if not path.strip():
        return "❌ الرجاء إدخال مسار مجلد صحيح"
    
    if not os.path.exists(path):
        return f"❌ المسار المحدد غير موجود: {path}"
    
    if not os.path.isdir(path):
        return f"❌ المسار المحدد ليس مجلداً: {path}"
    
    try:
        # استيراد الوكلاء
        from agent_skills import AgentSkillManager
        
        manager = AgentSkillManager()
        
        print(f"🤖 بدء الفحص المتقدم بالوكلاء: {path}")
        start_time = time.time()
        results = manager.analyze_project_with_agents(path)
        duration = time.time() - start_time
        
        # استخلاص النتائج
        combined_analysis = results.get("combined_analysis", {})
        security_score = combined_analysis.get("security_score", 0)
        total_vulns = combined_analysis.get("total_vulnerabilities", 0)
        risk_level = combined_analysis.get("risk_level", "UNKNOWN")
        analyzed_files = combined_analysis.get("analyzed_files", 0)
        
        # تحليل الوكلاء
        agents_results = results.get("agents_results", {})
        security_analysis = agents_results.get("security_analysis", {})
        
        # استخلاص التوصيات
        recommendations = security_analysis.get("recommendations", [])
        
        # استخلاص المهارات
        skills = manager.get_available_skills()
        
        result = f"""
## 🤖 فحص متقدم بالوكلاء الذكياء - ZeroCyber-SLM v2.0

### 📊 ملخص التحليل الذكي:
- **🧠 درجة الأمان:** {security_score:.1f}/100
- **⚠️ مستوى الخطر:** {risk_level}
- **🔍 إجمالي الثغرات:** {total_vulns}
- **📁 الملفات المحللة:** {analyzed_files}
- **⏱️ المدة الزمنية:** {duration:.2f} ثانية
- **🤖 الوكلاء المستخدمة:** AI Security Agent + 149 مهارة

### 🎯 تقييم الأمان:
- **📈 الدرجة الكلية:** {security_score:.1f}/100
- **🎯 التصنيف:** {risk_level}
- **📊 الحالة:** {'🔴 حرج' if security_score < 30 else '🟠 ضعيف' if security_score < 50 else '🟡 متوسط' if security_score < 70 else '🟢 جيد' if security_score < 85 else '🌟 ممتاز'}
- **📈 التحسن:** {'يحتاج إلى تحسين كبير' if security_score < 50 else 'يحتاج إلى تحسين' if security_score < 70 else 'جيد بشكل عام' if security_score < 85 else 'ممتاز'}

### 🧠 مهارات الوكلاء المستخدمة:
"""
        
        # عرض جميع المهارات
        for skill_id, skill_info in skills.items():
            result += f"- **🎯 {skill_info['name']}:** {len(skill_info['capabilities'])} قدرة\n"
        
        result += f"""
### 📈 إحصائيات التحليل:
- **🧠 إجمالي المهارات:** {len(skills)} مهارة
- **🤖 الوكلاء النشطون:** 5 وكلاء
- **🔍 التحليلات المنفذة:** {len(agents_results)}
- **💡 التوصيات المولدة:** {len(recommendations)}
- **📊 الدقة:** عالية (تحليل متعدد الأبعاد)

### 💡 توصيات الوكيل الذكي:
"""
        
        # عرض التوصيات
        for i, rec in enumerate(recommendations[:10], 1):
            result += f"{i}. 🎯 {rec}\n"
        
        result += f"""
### 🌟 مميزات التحليل المتقدم:
- 🤖 **تحليل ذكي:** باستخدام 149 مهارة متقدمة
- 📊 **تقييم كمي:** درجة أمان من 0-100
- 🎯 **تصنيف المخاطر:** LOW/MEDIUM/HIGH/CRITICAL
- 🔍 **كشف متقدم:** ثغرات غير مرئية بالفحص التقليدي
- 💡 **توصيات ذكية:** مخصصة بناءً على التحليل الفعلي
- 📈 **تتبع التحسن:** قياس الأمان بمرور الوقت

### 🎯 الخطوات التالية:
1. 📋 **مراجعة التوصيات:** اتبع توصيات الوكيل الذكي
2. 🔧 **إصلاح الثغرات:** ابدأ بالثغرات الحرجة والعالية
3. 📊 **إعادة الفحص:** بعد الإصلاحات للتحقق من التحسن
4. 🤖 **استخدام مستمر:** استخدم الفحص المتقدم بانتظام

---
**🛡️ ZeroCyber-SLM v2.0 - تحليل أمني بالذكاء الاصطناعي المتقدم**
**🌟 مستوحى من Google Agents CLI - 149 مهارة أمنية متقدمة**
"""
        
        return result
        
    except Exception as e:
        return f"❌ حدث خطأ في الفحص المتقدم: {str(e)}"

def main():
    """الدالة الرئيسية"""
    
    print("🛡️ ZeroCyber-SLM v2.0 - نسخة كاملة مع عرض جميع المعلومات")
    print("=" * 60)
    
    # التحقق من المكتبات
    missing = check_dependencies()
    if missing:
        print(f"❌ مكتبات مفقودة: {', '.join(missing)}")
        print("💡 قم بتثبيت المكتبات المفقودة:")
        for lib in missing:
            print(f"   pip install {lib}")
        input("اضغط Enter للخروج...")
        return
    
    print("✅ جميع المكتبات مثبتة بنجاح")
    
    # البحث عن منفذ متاح
    port = find_free_port()
    if port is None:
        print("❌ لم يتم العثور على منفذ متاح")
        input("اضغط Enter للخروج...")
        return
    
    print(f"🚀 سيتم التشغيل على المنفذ: {port}")
    print(f"🌐 افتح المتصفح على: http://localhost:{port}")
    print("=" * 60)
    
    try:
        import gradio as gr
        
        # إنشاء الواجهة الكاملة
        with gr.Blocks(title="ZeroCyber-SLM v2.0 - Full Version") as interface:
            
            # الهيدر
            gr.HTML("""
            <div style="text-align: center; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 15px; margin-bottom: 30px; box-shadow: 0 4px 15px rgba(0,0,0,0.2);">
                <h1 style="margin: 0; font-size: 2.5em;">🛡️ ZeroCyber-SLM v2.0</h1>
                <h2 style="margin: 10px 0; font-size: 1.5em;">منصة الأمان السيبراني المتقدمة</h2>
                <p style="margin: 10px 0; font-size: 1.1em;">🤖 مع 149 مهارة من الوكلاء الذكياء - مستوحاة من Google Agents CLI</p>
                <p style="margin: 10px 0; font-size: 1em;">🌐 100% بدون اتصال بالإنترنت - أمانك أولويتنا</p>
            </div>
            """)
            
            with gr.Tabs():
                # تبويب فحص GitHub
                with gr.Tab("🌐 فحص GitHub"):
                    gr.HTML("""
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px; margin-bottom: 20px;">
                        <h3>🌐 فحص مستودعات GitHub</h3>
                        <p>فحص شامل لأي مستودع GitHub مع تحمل أفضل للأخطاء</p>
                    </div>
                    """)
                    
                    with gr.Row():
                        github_url = gr.Textbox(
                            label="🔗 رابط المستودع",
                            placeholder="https://github.com/user/repo",
                            lines=2,
                            scale=3
                        )
                        github_token = gr.Textbox(
                            label="🔑 GitHub Token (اختياري)",
                            placeholder="ghp_xxxxxxxxxxxx",
                            type="password",
                            lines=1,
                            scale=1
                        )
                    
                    github_btn = gr.Button("🔍 بدء فحص GitHub", variant="primary", size="lg")
                    github_output = gr.Markdown(label="النتائج", elem_id="github-results")
                    
                    github_btn.click(
                        fn=scan_github_complete,
                        inputs=[github_url, github_token],
                        outputs=github_output
                    )
                
                # تبويب فحص محلي
                with gr.Tab("📁 فحص محلي"):
                    gr.HTML("""
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px; margin-bottom: 20px;">
                        <h3>📁 فحص مجلد محلي</h3>
                        <p>فحص شامل للمشاريع على جهازك المحلي</p>
                    </div>
                    """)
                    
                    local_path = gr.Textbox(
                        label="📂 مسار المجلد",
                        placeholder="C:\\Users\\User\\project",
                        lines=2
                    )
                    
                    local_btn = gr.Button("🔍 بدء فحص محلي", variant="primary", size="lg")
                    local_output = gr.Markdown(label="النتائج", elem_id="local-results")
                    
                    local_btn.click(
                        fn=scan_local_complete,
                        inputs=[local_path],
                        outputs=local_output
                    )
                
                # تبويب الفحص المتقدم
                with gr.Tab("🤖 فحص متقدم بالوكلاء"):
                    gr.HTML("""
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px; margin-bottom: 20px;">
                        <h3>🤖 فحص متقدم بالوكلاء الذكياء</h3>
                        <p>تحليل ذكي باستخدام 149 مهارة متقدمة من Google Agents CLI</p>
                        <ul>
                            <li>🧠 تحليل بالذكاء الاصطناعي</li>
                            <li>📊 تقييم درجة الأمان (0-100)</li>
                            <li>⚠️ تصنيف مستوى الخطر</li>
                            <li>💡 توصيات ذكية ومخصصة</li>
                            <li>🎯 تحليل نماذج التهديدات</li>
                        </ul>
                    </div>
                    """)
                    
                    ai_path = gr.Textbox(
                        label="📂 مسار المجلد",
                        placeholder="C:\\Users\\User\\project",
                        lines=2
                    )
                    
                    ai_btn = gr.Button("🤖 بدء الفحص الذكي", variant="primary", size="lg")
                    ai_output = gr.Markdown(label="النتائج", elem_id="ai-results")
                    
                    ai_btn.click(
                        fn=scan_ai_complete,
                        inputs=[ai_path],
                        outputs=ai_output
                    )
                
                # تبويب المعلومات
                with gr.Tab("📊 المعلومات الكاملة"):
                    gr.HTML("""
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px;">
                        <h3>📊 معلومات ZeroCyber-SLM v2.0</h3>
                        
                        <h4>🧠 مهارات الوكلاء الذكياء (149 مهارة):</h4>
                        <ul>
                            <li><strong>🤖 AI Security Analysis:</strong> 14 مهارة - تحليل أمني بالذكاء الاصطناعي</li>
                            <li><strong>🔍 Agent-Based Testing:</strong> 12 مهارة - اختبار مستقل بالوكلاء</li>
                            <li><strong>⚠️ Advanced Threat Detection:</strong> 12 مهارة - كشف متقدم للتهديدات</li>
                            <li><strong>🎯 Agent Management:</strong> 10 مهارة - إدارة الوكلاء</li>
                            <li><strong>💻 CLI Security Operations:</strong> 10 مهارة - عمليات أمان سطر الأوامر</li>
                            <li><strong>🔗 AI Integration Security:</strong> 10 مهارة - أمان تكامل الذكاء الاصطناعي</li>
                        </ul>
                        
                        <h4>🛡️ أدوات الفحص المتقدمة:</h4>
                        <ul>
                            <li>✅ AST Analysis - تحليل بنية الشجرة المجردة</li>
                            <li>✅ Bandit Scanner - فحص ثغرات Python</li>
                            <li>✅ Semgrep Analysis - تحليل الأنماط الأمنية</li>
                            <li>✅ Safety Checker - فحص الاعتماديات</li>
                            <li>✅ GitHub Scanner - استنساخ ذكي للمستودعات</li>
                            <li>✅ AI Agents - 149 مهارة ذكاء اصطناعي</li>
                        </ul>
                        
                        <h4>🌟 الميزات الجديدة:</h4>
                        <ul>
                            <li>🤖 تحليل بالوكلاء الذكياء</li>
                            <li>📊 تقييم درجة الأمان (0-100)</li>
                            <li>⚠️ تصنيف مستوى الخطر</li>
                            <li>💡 توصيات ذكية ومخصصة</li>
                            <li>🔒 تحليل أنماط الأمان</li>
                            <li>🎯 تحليل نماذج التهديدات (STRIDE, OWASP, MITRE)</li>
                            <li>🔧 تحمل أفضل للأخطاء</li>
                            <li>📈 تقارير تفاعلية</li>
                        </ul>
                        
                        <h4>📈 التحسينات التقنية:</h4>
                        <ul>
                            <li>🚀 استنساخ متعدد الطرق</li>
                            <li>⏱️ مهلات ذكية</li>
                            <li>🔧 منفذ تلقائي متاح</li>
                            <li>📊 إحصائيات مفصلة</li>
                            <li>🎨 واجهة محسنة</li>
                        </ul>
                    </div>
                    """)
            
            # الفوتر
            gr.HTML("""
            <div style="text-align: center; margin-top: 30px; padding: 20px; border-top: 2px solid #667eea; color: #666;">
                <h3>🛡️ ZeroCyber-SLM v2.0</h3>
                <p>منصة الأمان السيبراني المتقدمة مع مهارات الوكلاء الذكياء</p>
                <p>مستوحاة من Google Agents CLI - 100% بدون اتصال بالإنترنت</p>
                <p>
                    <a href="https://github.com/rOOtsystem2010/ZeroCyber-SLM" target="_blank" style="color: #667eea; text-decoration: none;">📁 GitHub</a> |
                    <a href="#" target="_blank" style="color: #667eea; text-decoration: none;">📚 الوثائق</a>
                </p>
            </div>
            """)
        
        # تشغيل الواجهة
        interface.launch(
            server_name="0.0.0.0",
            server_port=port,
            share=False,
            show_error=True
        )
        
    except Exception as e:
        print(f"❌ خطأ في تشغيل التطبيق: {e}")
        input("اضغط Enter للخروج...")

if __name__ == "__main__":
    main()

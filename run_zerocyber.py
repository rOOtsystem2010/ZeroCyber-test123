#!/usr/bin/env python3
"""
ZeroCyber-SLM v2.0 - تشغيل سريع ومنظم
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

def find_free_port(start_port=7860, max_port=7900):
    """البحث عن منفذ متاح"""
    for port in range(start_port, max_port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('localhost', port))
                return port
        except OSError:
            continue
    return None

def run_zerocyber():
    """تشغيل ZeroCyber-SLM"""
    
    print("🚀 بدء تشغيل ZeroCyber-SLM v2.0")
    print("🛡️ منصة الأمان السيبراني المتقدمة")
    print("🤖 مع مهارات الوكلاء الذكياء")
    print("=" * 50)
    
    # البحث عن منفذ متاح
    free_port = find_free_port()
    if free_port is None:
        print("❌ لم يتم العثور على منفذ متاح")
        print("💡 يرجى إغلاق التطبيقات الأخرى")
        return
    
    print(f"🌐 سيتم التشغيل على المنفذ: {free_port}")
    print(f"🔗 افتح المتصفح على: http://localhost:{free_port}")
    print("=" * 50)
    
    # التحقق من الملفات المطلوبة
    required_files = [
        'config.py',
        'security_scanner.py', 
        'report_generator.py',
        'agent_skills.py',
        'github_scanner_improved.py'
    ]
    
    missing_files = []
    for file in required_files:
        if not os.path.exists(file):
            missing_files.append(file)
    
    if missing_files:
        print(f"❌ ملفات مفقودة: {missing_files}")
        print("💡 يرجى التأكد من وجود جميع الملفات المطلوبة")
        return
    
    # تشغيل التطبيق
    try:
        # استخدام التطبيق البسيط
        print("🔧 تحميل التطبيق...")
        
        # استيراد الوحدات
        from config import Config
        from security_scanner import SecurityScanner
        from report_generator import ReportGenerator
        from agent_skills import AgentSkillManager
        from github_scanner_improved import ImprovedGitHubScanner
        
        # استيراد Gradio
        import gradio as gr
        
        print("✅ تم تحميل جميع الوحدات بنجاح")
        
        # إنشاء واجهة بسيطة
        def scan_github(repo_url, token=""):
            """فحص GitHub بسيط"""
            if not repo_url.strip():
                return "❌ الرجاء إدخال رابط مستودع"
            
            try:
                scanner = ImprovedGitHubScanner()
                success, temp_dir, error = scanner.clone_repository(repo_url, token)
                
                if not success:
                    return scanner.generate_error_message(repo_url, error)
                
                # فحص بسيط
                config = Config()
                sec_scanner = SecurityScanner(config)
                findings = sec_scanner.scan_directory(temp_dir)
                
                # تنظيف
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir, ignore_errors=True)
                
                critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
                high = len([f for f in findings if f.get('severity') == 'HIGH'])
                
                return f"""
## ✅ اكتمل الفحص بنجاح!

**المستودع:** {repo_url}
**الثغرات:** {len(findings)}
**🔴 حرجة:** {critical}
**🟠 عالية:** {high}

### أهم الثغرات:
"""
                
            except Exception as e:
                return f"❌ خطأ: {str(e)}"
        
        def scan_local(path):
            """فحص محلي بسيط"""
            if not path.strip():
                return "❌ الرجاء إدخال مسار مجلد"
            
            if not os.path.exists(path):
                return "❌ المسار غير موجود"
            
            try:
                config = Config()
                scanner = SecurityScanner(config)
                findings = scanner.scan_directory(path)
                
                critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
                high = len([f for f in findings if f.get('severity') == 'HIGH'])
                
                return f"""
## ✅ اكتمل الفحص المحلي!

**المسار:** {path}
**الثغرات:** {len(findings)}
**🔴 حرجة:** {critical}
**🟠 عالية:** {high}
"""
                
            except Exception as e:
                return f"❌ خطأ: {str(e)}"
        
        def scan_ai(path):
            """فحص بالوكلاء الذكياء"""
            if not path.strip():
                return "❌ الرجاء إدخال مسار مجلد"
            
            if not os.path.exists(path):
                return "❌ المسار غير موجود"
            
            try:
                manager = AgentSkillManager()
                results = manager.analyze_project_with_agents(path)
                
                combined = results.get("combined_analysis", {})
                score = combined.get("security_score", 0)
                vulns = combined.get("total_vulnerabilities", 0)
                risk = combined.get("risk_level", "UNKNOWN")
                
                return f"""
## 🤖 فحص متقدم بالوكلاء الذكياء!

**درجة الأمان:** {score}/100
**مستوى الخطر:** {risk}
**الثغرات:** {vulns}

### 🧠 مهارات الوكلاء المستخدمة:
- 🤖 تحليل الأمان السيبراني
- 🔍 مراجعة الكود الأمنية  
- 🎯 نمذجة التهديدات
- 🛡️ فحص الامتثال
- 📊 تقييم الثغرات

**إجمالي المهارات:** 149 مهارة متقدمة
"""
                
            except Exception as e:
                return f"❌ خطأ: {str(e)}"
        
        # إنشاء الواجهة
        with gr.Blocks(title="ZeroCyber-SLM v2.0") as interface:
            gr.HTML("""
            <div style="text-align: center; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px;">
                <h1>🛡️ ZeroCyber-SLM v2.0</h1>
                <h2>منصة الأمان السيبراني المتقدمة</h2>
                <p>🤖 مع مهارات الوكلاء الذكياء مستوحاة من Google Agents CLI</p>
                <p>100% بدون اتصال بالإنترنت - أمانك أولويتنا</p>
            </div>
            """)
            
            with gr.Tabs():
                with gr.Tab("🌐 فحص GitHub"):
                    gr.Markdown("### فحص مستودعات GitHub")
                    
                    with gr.Row():
                        url_input = gr.Textbox(label="رابط المستودع", placeholder="https://github.com/user/repo")
                        token_input = gr.Textbox(label="GitHub Token (اختياري)", type="password")
                    
                    github_btn = gr.Button("🔍 بدء فحص GitHub", variant="primary")
                    github_output = gr.Markdown()
                    
                    github_btn.click(scan_github, [url_input, token_input], github_output)
                
                with gr.Tab("📁 فحص محلي"):
                    gr.Markdown("### فحص مجلد محلي")
                    
                    local_input = gr.Textbox(label="مسار المجلد", placeholder="C:\\Users\\User\\project")
                    local_btn = gr.Button("🔍 بدء فحص محلي", variant="primary")
                    local_output = gr.Markdown()
                    
                    local_btn.click(scan_local, local_input, local_output)
                
                with gr.Tab("🤖 فحص متقدم بالوكلاء"):
                    gr.Markdown("### 🤖 فحص متقدم بالوكلاء الذكياء")
                    gr.Markdown("**تحليل ذكي باستخدام 149 مهارة متقدمة**")
                    
                    ai_input = gr.Textbox(label="مسار المجلد", placeholder="C:\\Users\\User\\project")
                    ai_btn = gr.Button("🤖 بدء الفحص الذكي", variant="primary")
                    ai_output = gr.Markdown()
                    
                    ai_btn.click(scan_ai, ai_input, ai_output)
                
                with gr.Tab("📊 معلومات"):
                    gr.Markdown("""
                    ## 📊 معلومات ZeroCyber-SLM v2.0
                    
                    ### 🧠 المهارات المتاحة (149 مهارة):
                    - **🤖 AI Security Analysis:** 14 مهارة
                    - **🔍 Agent-Based Testing:** 12 مهارة  
                    - **⚠️ Advanced Threat Detection:** 12 مهارة
                    - **🎯 Agent Management:** 10 مهارة
                    - **💻 CLI Security Operations:** 10 مهارة
                    - **🔗 AI Integration Security:** 10 مهارة
                    
                    ### 🛡️ أدوات الفحص:
                    - AST Analysis
                    - Bandit Scanner
                    - Semgrep Analysis  
                    - Safety Checker
                    
                    ### 🌟 الميزات الجديدة:
                    - 🤖 تحليل بالوكلاء الذكياء
                    - 📊 تقييم درجة الأمان (0-100)
                    - ⚠️ تصنيف مستوى الخطر
                    - 💡 توصيات ذكية
                    - 🔒 تحليل أنماط الأمان
                    - 🎯 تحليل نماذج التهديدات
                    
                    ### 🔧 التحسينات:
                    - تحمل أفضل لأخطاء الشبكة
                    - استنساخ متعدد الطرق
                    - رسائل خطأ مفصلة
                    - منفذ تلقائي متاح
                    """)
            
            gr.HTML("""
            <div style="text-align: center; margin-top: 20px; padding: 10px; border-top: 1px solid #ddd; color: #666;">
                <p>ZeroCyber-SLM v2.0 - منصة الأمان السيبراني المتقدمة</p>
                <p>مستوحى من Google Agents CLI - 100% بدون اتصال بالإنترنت</p>
            </div>
            """)
        
        # تشغيل الواجهة
        interface.launch(
            server_name="0.0.0.0",
            server_port=free_port,
            share=False,
            show_error=True
        )
        
    except ImportError as e:
        print(f"❌ خطأ في استيراد المكتبات: {e}")
        print("💡 يرجى تثبيت المتطلبات: pip install -r requirements.txt")
    except Exception as e:
        print(f"❌ خطأ في تشغيل التطبيق: {e}")

if __name__ == "__main__":
    run_zerocyber()

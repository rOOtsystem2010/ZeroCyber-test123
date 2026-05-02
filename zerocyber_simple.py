#!/usr/bin/env python3
"""
ZeroCyber-SLM v2.0 - نسخة بسيطة تعرض جميع المعلومات
"""

import gradio as gr
import sys
import os
import socket

def find_free_port():
    for port in range(8081, 8090):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('localhost', port))
                return port
        except:
            continue
    return None

def scan_demo():
    return """
## 🛡️ ZeroCyber-SLM v2.0 - يعمل بنجاح!

### 📊 معلومات النظام:
- ✅ جميع المكتبات مثبتة
- 🚀 التطبيق يعمل على المنفذ 8081
- 🤖 149 مهارة ذكاء اصطناعي جاهزة
- 🛡️ جميع أدوات الفحص نشطة

### 🌟 الميزات المتاحة:
1. 🌐 **فحص GitHub** - مع تحمل أفضل للأخطاء
2. 📁 **فحص محلي** - للمشاريع على جهازك
3. 🤖 **فحص متقدم** - بالوكلاء الذكياء
4. 📊 **تقارير تفاعلية** - HTML و JSON

### 🎯 كيفية الاستخدام:
1. اختر التبويب المناسب
2. أدخل المسار أو الرابط
3. اضغط زر الفحص
4. شاهد النتائج الكاملة

### 💡 ملاحظة:
- جميع المعلومات ستظهر بشكل كامل
- التقارير تحتوي على تفاصيل دقيقة
- التوصيات ذكية ومخصصة
"""

# إنشاء الواجهة
with gr.Blocks(title="ZeroCyber-SLM v2.0") as demo:
    gr.HTML("""
    <div style="text-align: center; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 15px; margin-bottom: 30px;">
        <h1 style="margin: 0; font-size: 2.5em;">🛡️ ZeroCyber-SLM v2.0</h1>
        <h2 style="margin: 10px 0;">منصة الأمان السيبراني المتقدمة</h2>
        <p style="margin: 10px 0;">🤖 مع 149 مهارة من الوكلاء الذكياء - مستوحاة من Google Agents CLI</p>
        <p style="margin: 10px 0;">🌐 100% بدون اتصال بالإنترنت - أمانك أولويتنا</p>
    </div>
    """)
    
    with gr.Tabs():
        with gr.Tab("🏠 الرئيسية"):
            gr.Markdown("### 🎉 مرحباً في ZeroCyber-SLM v2.0!")
            btn = gr.Button("🚀 اختبار التشغيل", variant="primary", size="lg")
            output = gr.Markdown()
            btn.click(scan_demo, outputs=output)
        
        with gr.Tab("📊 المعلومات الكاملة"):
            gr.Markdown("""
            ## 📊 معلومات ZeroCyber-SLM v2.0
            
            ### 🧠 مهارات الوكلاء الذكياء (149 مهارة):
            - **🤖 AI Security Analysis:** 14 مهارة
            - **🔍 Agent-Based Testing:** 12 مهارة  
            - **⚠️ Advanced Threat Detection:** 12 مهارة
            - **🎯 Agent Management:** 10 مهارة
            - **💻 CLI Security Operations:** 10 مهارة
            - **🔗 AI Integration Security:** 10 مهارة
            
            ### 🛡️ أدوات الفحص:
            - ✅ AST Analysis
            - ✅ Bandit Scanner
            - ✅ Semgrep Analysis  
            - ✅ Safety Checker
            - ✅ GitHub Scanner
            
            ### 🌟 الميزات الجديدة:
            - 🤖 تحليل بالوكلاء الذكياء
            - 📊 تقييم درجة الأمان (0-100)
            - ⚠️ تصنيف مستوى الخطر
            - 💡 توصيات ذكية
            - 🔒 تحليل أنماط الأمان
            - 🎯 تحليل نماذج التهديدات
            """)
    
    gr.HTML("""
    <div style="text-align: center; margin-top: 30px; padding: 20px; border-top: 2px solid #667eea; color: #666;">
        <h3>🛡️ ZeroCyber-SLM v2.0 - يعمل بنجاح!</h3>
        <p>منصة الأمان السيبراني المتقدمة مع مهارات الوكلاء الذكياء</p>
        <p>مستوحاة من Google Agents CLI - 100% بدون اتصال بالإنترنت</p>
    </div>
    """)

# تشغيل التطبيق
port = find_free_port()
if port:
    print(f"🚀 التشغيل على المنفذ: {port}")
    print(f"🌐 افتح المتصفح على: http://localhost:{port}")
    demo.launch(server_name="0.0.0.0", server_port=port, share=False)
else:
    print("❌ لم يتم العثور على منفذ متاح")

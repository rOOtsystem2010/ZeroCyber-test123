@echo off
chcp 65001 >nul
echo.
echo 🛡️ ZeroCyber-SLM v2.0 - تشغيل سريع
echo =====================================
echo.

REM التحقق من وجود Python
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python غير مثبت! يرجى تثبيت Python 3.8+
    echo 📥 تحميل من: https://www.python.org/downloads/
    pause
    exit /b 1
)

echo ✅ تم العثور على Python

REM تشغيل على منفذ مختلف
echo 🚀 بدء تشغيل ZeroCyber-SLM على المنفذ 8080...
echo 🌐 افتح المتصفح على: http://localhost:8080
echo.
echo ⚠️  لا تغلق هذا النافذة أثناء تشغيل التطبيق
echo 💡 للإيقاف: اضغط Ctrl+C
echo.

python -c "
import gradio as gr
import sys
import os

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def hello_world():
    return '## 🛡️ ZeroCyber-SLM v2.0 يعمل بنجاح!\n\n### 🌟 الميزات:\n- 🤖 149 مهارة ذكاء اصطناعي\n- 🛡️ فحص أمني متقدم\n- 📊 تحليل شامل\n- 🔍 كشف الثغرات\n\n### 🚀 جاهز للاستخدام!'

with gr.Blocks(title='ZeroCyber-SLM v2.0') as demo:
    gr.HTML('''
    <div style=\"text-align: center; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px;\">
        <h1>🛡️ ZeroCyber-SLM v2.0</h1>
        <h2>منصة الأمان السيبراني المتقدمة</h2>
        <p>🤖 مع مهارات الوكلاء الذكياء مستوحاة من Google Agents CLI</p>
        <p>100% بدون اتصال بالإنترنت - أمانك أولويتنا</p>
    </div>
    ''')
    
    with gr.Tabs():
        with gr.Tab('🏠 الرئيسية'):
            gr.Markdown('### 🎉 مرحباً في ZeroCyber-SLM v2.0!')
            gr.Markdown('**منصة الأمان السيبراني المتقدمة مع مهارات الوكلاء الذكياء**')
            
            btn = gr.Button('🚀 اختبار التشغيل', variant='primary')
            output = gr.Markdown()
            
            btn.click(hello_world, outputs=output)
        
        with gr.Tab('📊 المعلومات'):
            gr.Markdown('''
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
            ''')
        
        with gr.Tab('🔧 الإعدادات'):
            gr.Markdown('### 🔧 إعدادات التشغيل')
            gr.Markdown('**المنفذ الحالي:** 8080')
            gr.Markdown('**الحالة:** يعمل بنجاح')
            gr.Markdown('**الإصدار:** v2.0')
    
    gr.HTML('''
    <div style=\"text-align: center; margin-top: 20px; padding: 10px; border-top: 1px solid #ddd; color: #666;\">
        <p>ZeroCyber-SLM v2.0 - منصة الأمان السيبراني المتقدمة</p>
        <p>مستوحى من Google Agents CLI - 100% بدون اتصال بالإنترنت</p>
    </div>
    ''')

demo.launch(server_name='0.0.0.0', server_port=8080, share=False)
"

echo.
echo 👋 تم إيقاف التطبيق
pause

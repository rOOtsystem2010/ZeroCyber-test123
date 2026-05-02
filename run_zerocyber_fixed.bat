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

python -c "import gradio as gr; import sys; import os; sys.path.append(os.path.dirname(os.path.abspath(__file__))); exec(open('run_zerocyber.py').read())"

echo.
echo 👋 تم إيقاف التطبيق
pause

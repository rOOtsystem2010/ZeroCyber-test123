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

REM التحقق من وجود البيئة الافتراضية
if not exist "venv" (
    echo 📦 إنشاء البيئة الافتراضية...
    python -m venv venv
    if errorlevel 1 (
        echo ❌ فشل في إنشاء البيئة الافتراضية
        pause
        exit /b 1
    )
    echo ✅ تم إنشاء البيئة الافتراضية
)

REM تفعيل البيئة الافتراضية
echo 🔧 تفعيل البيئة الافتراضية...
call venv\Scripts\activate

REM تثبيت المتطلبات
echo 📦 تثبيت المتطلبات...
pip install -r requirements.txt
if errorlevel 1 (
    echo ❌ فشل في تثبيت المتطلبات
    pause
    exit /b 1
)

REM تثبيت أدوات الأمان
echo 🛡️ تثبيت أدوات الأمان...
pip install bandit semgrep safety

REM التحقق من التثبيت
echo 🔍 التحقق من التثبيت...
python -c "import gradio, torch, transformers; print('✅ المكتبات الرئيسية مثبتة')" 2>nul
if errorlevel 1 (
    echo ❌ هناك مشكلة في تثبيت المكتبات
    pause
    exit /b 1
)

echo.
echo 🚀 بدء تشغيل ZeroCyber-SLM...
echo 🌐 سيتم فتح المتصفح على: http://localhost:7860
echo.
echo ⚠️  لا تغلق هذا النافذة أثناء تشغيل التطبيق
echo 💡 للإيقاف: اضغط Ctrl+C
echo.

REM تشغيل التطبيق
python app_improved.py

echo.
echo 👋 تم إيقاف التطبيق
pause

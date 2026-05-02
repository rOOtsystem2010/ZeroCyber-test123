#!/bin/bash

echo "🛡️ ZeroCyber-SLM v2.0 - تشغيل سريع"
echo "====================================="
echo

# التحقق من وجود Python
if ! command -v python3 &> /dev/null; then
    echo "❌ Python3 غير مثبت! يرجى تثبيت Python 3.8+"
    echo "📥 Ubuntu/Debian: sudo apt-get install python3 python3-pip python3-venv"
    echo "📥 CentOS/RHEL: sudo yum install python3 python3-pip"
    echo "📥 macOS: brew install python3"
    exit 1
fi

echo "✅ تم العثور على Python3"

# التحقق من وجود البيئة الافتراضية
if [ ! -d "venv" ]; then
    echo "📦 إنشاء البيئة الافتراضية..."
    python3 -m venv venv
    if [ $? -ne 0 ]; then
        echo "❌ فشل في إنشاء البيئة الافتراضية"
        exit 1
    fi
    echo "✅ تم إنشاء البيئة الافتراضية"
fi

# تفعيل البيئة الافتراضية
echo "🔧 تفعيل البيئة الافتراضية..."
source venv/bin/activate

# تثبيت المتطلبات
echo "📦 تثبيت المتطلبات..."
pip install -r requirements.txt
if [ $? -ne 0 ]; then
    echo "❌ فشل في تثبيت المتطلبات"
    exit 1
fi

# تثبيت أدوات الأمان
echo "🛡️ تثبيت أدوات الأمان..."
pip install bandit semgrep safety

# التحقق من التثبيت
echo "🔍 التحقق من التثبيت..."
python -c "import gradio, torch, transformers; print('✅ المكتبات الرئيسية مثبتة')" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "❌ هناك مشكلة في تثبيت المكتبات"
    exit 1
fi

echo
echo "🚀 بدء تشغيل ZeroCyber-SLM..."
echo "🌐 سيتم فتح المتصفح على: http://localhost:7860"
echo
echo "⚠️  لا تغلق هذا النافذة أثناء تشغيل التطبيق"
echo "💡 للإيقاف: اضغط Ctrl+C"
echo

# تشغيل التطبيق
python app_improved.py

echo
echo "👋 تم إيقاف التطبيق"

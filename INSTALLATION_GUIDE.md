# 📋 دليل التثبيت والتشغيل الكامل - ZeroCyber-SLM v2.0

## 🚀 طريقتان للتشغيل

### 🔥 الطريقة الأولى: سطر الأوامر (CLI) - للمحترفين
### 🎨 الطريقة الثانية: الواجهة الرسومية (GUI) - للجميع

---

## 🔥 الطريقة الأولى: التشغيل عبر سطر الأوامر

### 📋 المتطلبات الأساسية
- **Python 3.8+** (موصى به Python 3.10)
- **Git** (للتحميل من GitHub)
- **4GB RAM** على الأقل
- **2GB مساحة تخزين حرة**

### 🛠️ خطوات التثبيت

#### الخطوة 1: استنساخ المستودع
```bash
# باستخدام Git
git clone https://github.com/rOOtsystem2010/ZeroCyber-SLM.git
cd ZeroCyber-SLM

# أو التحميل المباشر
# https://github.com/rOOtsystem2010/ZeroCyber-SLM/archive/refs/heads/main.zip
```

#### الخطوة 2: إنشاء البيئة الافتراضية
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

#### الخطوة 3: تثبيت المتطلبات
```bash
# تثبيت جميع المكتبات المطلوبة
pip install -r requirements.txt

# تأكد من تثبيت أدوات الأمان
pip install bandit semgrep safety
```

#### الخطوة 4: التحقق من التثبيت
```bash
# التحقق من المكتبات الرئيسية
python -c "import gradio, torch, transformers; print('✅ كل المكتبات مثبتة بنجاح')"

# التحقق من أدوات الأمان
bandit --version
semgrep --version
safety --version
```

### 🎯 طرق التشغيل

#### 1. تشغيل الواجهة الرسومية
```bash
# التشغيل الأساسي
python app_improved.py

# التشغيل مع تحديد المنفذ
python app_improved.py --port 8080

# التشغيل بدون فتح المتصفح تلقائياً
python app_improved.py --no-browser
```

#### 2. الفحص المباشر عبر سطر الأوامر
```bash
# فحص مشروع محلي
python -c "
from security_scanner import SecurityScanner
from config import Config
scanner = SecurityScanner(Config())
findings = scanner.scan_directory('C:/path/to/project')
print(f'تم العثور على {len(findings)} ثغرة')
"

# فحص مستودع GitHub
python -c "
from app_improved import ZeroCyberApp
app = ZeroCyberApp()
result = app.scan_github_repo('https://github.com/user/repo')
print(result)
"
```

#### 3. إنشاء تقارير مخصصة
```bash
# تقرير HTML مخصص
python -c "
from report_generator import ReportGenerator
from security_scanner import SecurityScanner
from config import Config

scanner = SecurityScanner(Config())
findings = scanner.scan_directory('project_path')
reporter = ReportGenerator(Config())
reporter.save_report(findings, {'path': 'project_path'}, 'custom_report.html')
"
```

### ⚡ أوامر سريعة
```bash
# فحص سريع للمجلد الحالي
python -c "
from security_scanner import SecurityScanner
from config import Config
scanner = SecurityScanner(Config())
findings = scanner.scan_directory('.')
print(f'🔍 تم العثور على {len(findings)} ثغرة في المجلد الحالي')
"

# فحص مشروع Django
python -c "
from security_scanner import SecurityScanner
from config import Config
scanner = SecurityScanner(Config())
findings = scanner.scan_directory('myproject')
critical = [f for f in findings if f.get('severity') == 'CRITICAL']
print(f'🚨 {len(critical)} ثغرة حرجة في مشروع Django')
"
```

---

## 🎨 الطريقة الثانية: الواجهة الرسومية (GUI)

### 🌐 خطوات التشغيل السريع

#### الخطوة 1: تشغيل التطبيق
```bash
# الدخول لمجلد المشروع
cd ZeroCyber-SLM

# تفعيل البيئة الافتراضية
venv\Scripts\activate  # Windows
# أو
source venv/bin/activate  # Linux/macOS

# تشغيل التطبيق
python app_improved.py
```

#### الخطوة 2: فتح الواجهة
- سيتم فتح المتصفح تلقائياً على: `http://localhost:7860`
- إذا لم يفتح، افتح الرابط يدوياً في المتصفح

### 🖥️ استخدام الواجهة الرسومية

#### 1. فحص GitHub
1. اذهب إلى تبويب **"🌐 فحص GitHub"**
2. أدخل رابط المستودع: `https://github.com/user/repo`
3. أدخل Token GitHub (اختياري للوصول الخاص)
4. اضغط **"🔍 بدء فحص GitHub"**
5. انتظر النتائج واعرض التقرير

#### 2. فحص محلي
1. اذهب إلى تبويب **"📁 فحص محلي"**
2. أدخل مسار المجلد: `C:\Users\User\my-project`
3. اضغط **"🔍 بدء فحص محلي"**
4. شاهد النتائج مباشرة

#### 3. تخصيص الإعدادات
1. اذهب إلى تبويب **"⚙️ الإعدادات"**
2. عدل الإعدادات حسب الحاجة:
   - عدد الملفات: 1000
   - حجم الملف: 2MB
   - مدة الفحص: 600 ثانية
   - تفعيل/تعطيل الأدوات

### 📊 قراءة التقارير

#### تقارير HTML
- تفتح مباشرة في المتصفح
- تصميم تفاعلي باللغة العربية
- إحصائيات مرئية وتفاصيل كاملة

#### تقارير JSON
- للتكامل مع الأنظمة الأخرى
- بيانات منظمة للاستخدام الآلي

---

## 🛠️ استكشاف الأخطاء وإصلاحها

### مشاكل شائعة وحلولها

#### 1. مشكلة في تثبيت المكتبات
```bash
# الحل: تحديث pip وتثبيت يدوي
python -m pip install --upgrade pip
pip install gradio==4.44.0 torch==2.1.2 transformers==4.36.2

# إذا فشل، استخدم conda
conda install -c conda-forge gradio pytorch transformers
```

#### 2. مشكلة في Git
```bash
# تثبيت Git
# Windows: https://git-scm.com/download/win
# Linux: sudo apt-get install git
# macOS: brew install git
```

#### 3. مشكلة في المنفذ 7860
```bash
# تشغيل على منفذ آخر
python app_improved.py --port 8080
# أو
python app_improved.py --port 5000
```

#### 4. مشكلة في أدوات الأمان
```bash
# تثبيت يدوي
pip install bandit semgrep safety

# التحقق من التثبيت
where bandit  # Windows
which bandit  # Linux/macOS
```

#### 5. مشكلة في الذاكرة
```bash
# تقليل عدد العمال والملفات
python -c "
from config import Config
config = Config(max_files=100, workers=2, timeout=60)
print('✅ تم تقليل استهلاك الموارد')
"
```

---

## 📱 اختيار الطريقة المناسبة

### 🔥 متى تستخدم سطر الأوامر؟
- **المطورون المحترفون**
- **الأتمتة والنصوص البرمجية**
- **دمج مع CI/CD**
- **فحص مشاريع كبيرة**
- **التحكم الدقيق في الإعدادات**

### 🎨 متى تستخدم الواجهة الرسومية؟
- **المبتدئين والمستخدمين العاديين**
- **الفحص السريع والسهل**
- **عرض التقارير بشكل جميل**
- **التفاعل البصري مع النتائج**
- **الاستخدام اليومي**

---

## 🚀 أمثلة عملية

### مثال 1: فحص مشروع Flask
```bash
# سطر الأوامر
python -c "
from security_scanner import SecurityScanner
from config import Config
scanner = SecurityScanner(Config())
findings = scanner.scan_directory('my_flask_app')
print(f'🔍 تم العثور على {len(findings)} ثغرة في مشروع Flask')
"

# الواجهة الرسومية
# 1. افتح http://localhost:7860
# 2. اذهب إلى تبويب "فحص محلي"
# 3. أدخل مسار مشروع Flask
# 4. اضغط "بدء الفحص"
```

### مثال 2: فحص مستودع GitHub
```bash
# سطر الأوامر
python -c "
from app_improved import ZeroCyberApp
app = ZeroCyberApp()
result = app.scan_github_repo('https://github.com/django/django')
print(result)
"

# الواجهة الرسومية
# 1. افتح http://localhost:7860
# 2. اذهب إلى تبويب "فحص GitHub"
# 3. أدخل رابط Django
# 4. اضغط "بدء فحص GitHub"
```

---

## ✅ التحقق من التشغيل الصحيح

### اختبار سريع
```bash
# تشغيل اختبار بسيط
python test_magika.py

# أو اختبار مباشر
python -c "
from security_scanner import SecurityScanner
from config import Config
scanner = SecurityScanner(Config())
findings = scanner.scan_file('config.py')
print(f'✅ النظام يعمل: تم العثور على {len(findings)} ثغرة')
"
```

### فحص الواجهة
- افتح `http://localhost:7860`
- يجب أن ترى واجهة ZeroCyber-SLM
- جرب فحص مجلد بسيط للتأكد

---

## 🎯 نصائح احترافية

### 1. تحسين الأداء
```bash
# للمشاريع الكبيرة
python -c "
from config import Config
config = Config(max_files=2000, workers=12, timeout=1800)
print('⚡ إعدادات عالية الأداء')
"
```

### 2. تخصيص التقارير
```bash
# حفظ التقارير في مجلد معين
python -c "
from report_generator import ReportGenerator
reporter = ReportGenerator(Config())
reporter.config.output_format = 'html'
print('📊 إعدادات التقارير المخصصة')
"
```

### 3. الأمان المتقدم
```bash
# تفعيل الوضع الصارم
python -c "
from config import Config
config = Config(strict_mode=True, enable_ai_validation=True)
print('🛡️ وضع الأمان الصارم')
"
```

---

## 📞 الدعم والمساعدة

### إذا واجهت مشاكل:
1. **تحقق من المتطلبات** - Python 3.8+ و 4GB RAM
2. **حدث المكتبات** - `pip install --upgrade -r requirements.txt`
3. **استخدم بيئة نظيفة** - `venv` جديد
4. **تحقق من الشبكة** - لبعض عمليات GitHub

### روابط مفيدة:
- **GitHub**: https://github.com/rOOtsystem2010/ZeroCyber-SLM
- **الوثائق**: README.md
- **الأمثلة**: test_magika.py

---

## 🎉 تهانينا!

الآن لديك ZeroCyber-SLM v2.0 يعمل على جهازك! 🛡️

**اختر الطريقة التي تناسبك وابدأ فحص مشاريعك فوراً!**

---

**🔐 ZeroCyber-SLM - أمانك أولويتنا - 100% بدون اتصال بالإنترنت**

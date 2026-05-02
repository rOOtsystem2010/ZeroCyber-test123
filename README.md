---
title: ZeroCyber-SLM
emoji: 🛡️
colorFrom: blue
colorTo: purple
sdk: docker
pinned: true
license: mit
short_description: AI Cybersecurity — Threat Detection & Attack Narratives
tags:
  - cybersecurity
  - threat-detection
  - security
  - MITRE
  - OWASP
  - forensics
---

# 🛡️ ZeroCyber-SLM v2.0 - منصة الأمان السيبراني المتقدمة

> أول منصة ذكاء اصطناعي للأمان السيبراني مصممة للعمل 100% بدون اتصال بالإنترنت مع عدم تسريب أي بيانات

## 📋 نبذة عن المشروع

ZeroCyber-SLM هي منصة أمنية متطورة تجمع بين أدوات الفحص الثابت (SAST) والتحليل الديناميكي للكشف عن الثغرات الأمنية في تطبيقات Python. تعمل المنصة بالكامل بدون اتصال بالإنترنت مما يضمن خصوصية وأمان البيانات.

## ✨ المميزات الرئيسية

### 🔐 الأمان والخصوصية
- **عمل 100% بدون اتصال بالإنترنت** - حماية كاملة للبيانات
- **عدم تسريب البيانات** - جميع التحليلات تتم محلياً
- **ترخيص MIT** - مفتوح المصدر ومناسب للاستخدام التجاري
- **معالجة آمنة للملفات** - حماية من ثغرات RCE وحقن الكود

### 🛠️ التقنية المتقدمة
- **دمج أدوات متعددة** - Bandit + Semgrep + Safety + AST Analysis
- **واجهة مستخدم حديثة** - Gradio Interface بتصميم عصري
- **دعم Docker** - سهولة النشر والتشغيل في البيئات المختلفة
- **معالجة متوازية** - سرعة عالية في تحليل المشاريع الكبيرة

### 📊 قدرات الأمان الشاملة
- **دعم OWASP Top 10** - تغطية كاملة لأخطر الثغرات
- **MITRE ATT&CK Framework** - ربط الثغرات بتقنيات الهجوم
- **CWE Mapping** - تصنيف الثغرات حسب المعايير العالمية
- **تقارير مفصلة** - HTML و JSON مع إحصائيات كاملة

### 🎯 الثغرات المدعومة
- **SQL Injection** - حقن SQL
- **Cross-Site Scripting (XSS)** - هجمات البرمجة النصية عبر المواقع
- **Command Injection** - حقن الأوامر
- **Path Traversal** - اجتياز المسارات
- **Server-Side Request Forgery (SSRF)** - تزوير الطلب من جانب الخادم
- **Code Injection** - حقن الكود
- **Insecure Deserialization** - إلغاء التسلسل غير الآمن
- **Cryptographic Failures** - أخطاء التشفير
- **Broken Authentication** - مصادقة معيبة
- **Security Misconfiguration** - إعدادات أمان غير صحيحة

## 🚀 التثبيت والاستخدام

### المتطلبات الأساسية
- Python 3.8 أو أحدث
- Git (للتحميل من GitHub)
- 4GB RAM على الأقل
- 2GB مساحة تخزين حرة

### التثبيت السريع

#### الطريقة الأولى: التثبيت المباشر
```bash
# استنساخ المستودع
git clone https://github.com/rOOtsystem2010/ZeroCyber-SLM.git
cd ZeroCyber-SLM

# إنشاء بيئة افتراضية
python -m venv venv
source venv/bin/activate  # في Linux/macOS
# أو
venv\Scripts\activate  # في Windows

# تثبيت المتطلبات
pip install -r requirements.txt

# تشغيل التطبيق
python app_improved.py
```

#### الطريقة الثانية: استخدام Docker
```bash
# بناء الصورة
docker build -t zerocyber-slm .

# تشغيل الحاوية
docker run -p 7860:7860 zerocyber-slm
```

### استخدام واجهة الويب

بعد التشغيل، افتح المتصفح على `http://localhost:7860` وستجد:

1. **تبويب فحص GitHub** - لفحص المستودعات العامة والخاصة
2. **تبويب الفحص المحلي** - لفحص المشاريع على جهازك
3. **تبويب الإعدادات** - لتخصيص معايير الفحص
4. **تبويب الإحصائيات** - لعرض إحصائيات الفحص

## 📖 دليل الاستخدام المتقدم

### فحص مستودع GitHub
```python
# باستخدام Token للوصول الخاص
result = app.scan_github_repo(
    "https://github.com/user/repo",
    github_token="ghp_xxxxxxxxxxxx"
)
```

### فحص مجلد محلي
```python
# فحص مجلد مشروع محلي
result = app.scan_local_directory("C:/Users/User/my-project")
```

### تخصيص الإعدادات
```python
from config import Config

config = Config(
    max_files=2000,        # زيادة عدد الملفات
    max_file_size=5_000_000,  # 5MB كحد أقصى
    timeout=900,           # 15 دقيقة
    workers=12             # زيادة عدد العمال
)
```

## 🏗️ هيكل المشروع

```
ZeroCyber-SLM/
├── app_improved.py          # التطبيق الرئيسي المحسن
├── config.py               # ملف الإعدادات والتكوين
├── security_scanner.py     # وحدة الفحص الأمني
├── report_generator.py     # وحدة إنشاء التقارير
├── secure_loader.py        # وحدة التحميل الآمن
├── requirements.txt         # مكتبات Python المطلوبة
├── Dockerfile             # إعدادات Docker
├── README.md              # هذا الملف
└── logs/                  # مجلد السجلات
```

## 🔧 التكوين المتقدم

### إعدادات الأدوات
```python
# تفعيل/تعطيل الأدوات
config.enable_bandit = True      # فحص Bandit
config.enable_semgrep = True     # فحص Semgrep
config.enable_safety = True      # فحص الاعتماديات
config.enable_codeql = False      # CodeQL CLI
config.enable_clang = False       # Clang Analyzer
```

### إعدادات الأداء
```python
# تحسين الأداء للمشاريع الكبيرة
config.max_file_size = 10_000_000  # 10MB
config.max_files = 5000             # 5000 ملف
config.timeout = 1800               # 30 دقيقة
config.workers = 16                 # 16 عاملاً متوازياً
```

## 📊 أنواع التقارير

### تقرير HTML
- واجهة تفاعلية جميلة
- إحصائيات مرئية
- ترتيب حسب الخطورة
- دعم كامل للغة العربية

### تقرير JSON
- مناسب للتكامل مع الأنظمة الأخرى
- بيانات منظمة
- سهل التحليل الآلي

## 🛡️ معايير الأمان المدعومة

### OWASP Top 10 2021
- A01: Broken Access Control
- A02: Cryptographic Failures
- A03: Injection
- A04: Insecure Design
- A05: Security Misconfiguration
- A06: Vulnerable Components
- A07: Authentication Failures
- A08: Software/Data Integrity Failures
- A09: Logging/Monitoring Failures
- A10: Server-Side Request Forgery

### MITRE ATT&CK
- Initial Access (TA0001)
- Execution (TA0002)
- Persistence (TA0003)
- Privilege Escalation (TA0004)
- Defense Evasion (TA0005)
- Credential Access (TA0006)
- Discovery (TA0007)
- Lateral Movement (TA0008)
- Collection (TA0009)
- Exfiltration (TA0010)

## 🔍 أمثلة عملية

### مثال 1: فحص مشروع Django
```bash
python app_improved.py
# في واجهة الويب، أدخل مسار مشروع Django
# النتيجة: تقرير مفصل بثغرات SQL Injection و XSS
```

### مثال 2: فحص مشروع Flask
```python
from security_scanner import SecurityScanner
from config import Config

scanner = SecurityScanner(Config())
findings = scanner.scan_directory("/path/to/flask/project")
print(f"تم العثور على {len(findings)} ثغرة")
```

### مثال 3: تقرير مخصص
```python
from report_generator import ReportGenerator

reporter = ReportGenerator(Config())
html_report = reporter.generate_html_report(findings, scan_info)
with open("custom_report.html", "w") as f:
    f.write(html_report)
```

## 🚨 تحذيرات الأمان

### استخدام آمن
- دائماً استخدم `weights_only=True` مع `torch.load()`
- تجنب `eval()` و `exec()` في الكود الإنتاجي
- استخدم `yaml.safe_load()` بدلاً من `yaml.load()`
- تحقق من صحة المدخلات دائماً

### ثغرات تم إصلاحها
- ✅ ثغرة torch.load() RCE
- ✅ ثغرة pickle.load() غير الآمن
- ✅ ثغرة yaml.load() غير الآمن
- ✅ ثغرة eval() غير الآمن

## 🔄 التحديثات والإصدارات

### v2.0 (الإصدار الحالي)
- ✅ إعادة هيكلة الكود بالكامل
- ✅ تحسين الأمان والخصوصية
- ✅ زيادة حدود الأداء
- ✅ واجهة مستخدم محسنة
- ✅ دعم كامل للغة العربية

### v1.0 (الإصدار الأصلي)
- ✅ الفحص الأساسي
- ✅ واجهة Gradio
- ✅ تقارير HTML

## 🤝 المساهمة في المشروع

نرحب بالمساهمات! يرجى اتباع الخطوات التالية:

1. Fork المستودع
2. إنشاء فرع جديد (`git checkout -b feature/amazing-feature`)
3. إجراء التغييرات
4. إضافة الاختبارات
5. إنشاء Pull Request

### معايير الكود
- استخدام Python 3.8+
- اتباع PEP 8
- إضافة تعليقات باللغة العربية
- كتابة اختبارات للوظائف الجديدة

## 📞 الدعم والمساعدة

### الإبلاغ عن المشاكل
- [GitHub Issues](https://github.com/rOOtsystem2010/ZeroCyber-SLM/issues)
- البريد الإلكتروني: security@zerocyber.com

### الوثائق الإضافية
- [دليل المطور](docs/developer-guide.md)
- [API Reference](docs/api-reference.md)
- [أمثلة عملية](docs/examples.md)

## 📄 الترخيص

هذا المشروع مرخص تحت ترخيص MIT License - راجع ملف [LICENSE](LICENSE) للتفاصيل.

## 🙏 الشكر والتقدير

- فريق OWASP لمعايير الأمان
- فريق MITRE ATT&CK
- مطوري Bandit, Semgrep, Safety
- مجتمع Python مفتوح المصدر

---

## 🔗 روابط مهمة

- **GitHub:** https://github.com/rOOtsystem2010/ZeroCyber-SLM
- **OWASP Top 10:** https://owasp.org/Top10/
- **MITRE ATT&CK:** https://attack.mitre.org/
- **CWE:** https://cwe.mitre.org/

---

### 📞 اتصل بنا

- **الموقع:** https://zerocyber.com
- **البريد:** info@zerocyber.com
- **تويتر:** @ZeroCyberSec

---

**🛡️ ZeroCyber-SLM - أمانك أولويتنا - 100% بدون اتصال بالإنترنت**
#   Z e r o C y b e r - H F - S p a c e 1  
 
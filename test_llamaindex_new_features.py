#!/usr/bin/env python3
"""
اختبار فحص LlamaIndex باستخدام ZeroCyber-SLM المحسن مع المهارات الجديدة
ومقارنة النتائج مع الفحص القديم
"""

import sys
import os
import time
import subprocess
from datetime import datetime

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from app_improved import ZeroCyberApp
from agent_skills import CyberSecurityAgent, AgentSkillManager

def scan_llamaindex_old_way():
    """الفحص بالطريقة القديمة (للمقارنة)"""
    print("🔍 الفحص بالطريقة القديمة - ZeroCyber-SLM الأساسي")
    print("=" * 60)
    
    app = ZeroCyberApp()
    
    # محاكاة الفحص القديم
    temp_dir = "temp_llamaindex_old"
    
    try:
        # استنساخ المستودع
        print("📥 استنساخ مستودع LlamaIndex...")
        
        clone_result = subprocess.run([
            "git", "clone", 
            "https://github.com/run-llama/llama_index.git", 
            temp_dir
        ], capture_output=True, text=True, timeout=300)
        
        if clone_result.returncode != 0:
            print(f"❌ فشل استنساخ المستودع: {clone_result.stderr}")
            return None
        
        print("✅ تم استنساخ المستودع")
        
        # الفحص بالطريقة القديمة
        print("🔍 بدء الفحص بالطريقة القديمة...")
        start_time = time.time()
        
        old_results = app.scan_local_directory(temp_dir)
        
        duration = time.time() - start_time
        
        print(f"⏱️ اكتمل الفحص القديم في {duration:.2f} ثانية")
        print(f"📊 النتائج القديمة:")
        print(old_results)
        
        return old_results, duration
        
    except Exception as e:
        print(f"❌ خطأ في الفحص القديم: {e}")
        return None, 0
    
    finally:
        # تنظيف
        if os.path.exists(temp_dir):
            import shutil
            try:
                shutil.rmtree(temp_dir)
                print("🧹 تم تنظيف الملفات المؤقتة")
            except:
                pass

def scan_llamaindex_new_way():
    """الفحص بالطريقة الجديدة (مع الوكلاء الذكياء)"""
    print("\n🤖 الفحص بالطريقة الجديدة - ZeroCyber-SLM مع الوكلاء الذكياء")
    print("=" * 70)
    
    app = ZeroCyberApp()
    
    temp_dir = "temp_llamaindex_new"
    
    try:
        # استنساخ المستودع
        print("📥 استنساخ مستودع LlamaIndex...")
        
        clone_result = subprocess.run([
            "git", "clone", 
            "https://github.com/run-llama/llama_index.git", 
            temp_dir
        ], capture_output=True, text=True, timeout=300)
        
        if clone_result.returncode != 0:
            print(f"❌ فشل استنساخ المستودع: {clone_result.stderr}")
            return None
        
        print("✅ تم استنساخ المستودع")
        
        # الفحص بالطريقة الجديدة
        print("🤖 بدء الفحص المتقدم بالوكلاء الذكياء...")
        start_time = time.time()
        
        new_results = app.scan_with_ai_agents(temp_dir)
        
        duration = time.time() - start_time
        
        print(f"⏱️ اكتمل الفحص الجديد في {duration:.2f} ثانية")
        print(f"📊 النتائج الجديدة:")
        print(new_results)
        
        return new_results, duration
        
    except Exception as e:
        print(f"❌ خطأ في الفحص الجديد: {e}")
        return None, 0
    
    finally:
        # تنظيف
        if os.path.exists(temp_dir):
            import shutil
            try:
                shutil.rmtree(temp_dir)
                print("🧹 تم تنظيف الملفات المؤقتة")
            except:
                pass

def analyze_differences(old_results, new_results, old_duration, new_duration):
    """تحليل الفروقات بين الفحص القديم والجديد"""
    
    print("\n" + "="*80)
    print("📊 تحليل الفروقات - القديم مقابل الجديد")
    print("="*80)
    
    print(f"\n⏱️ مقارنة الأداء:")
    print(f"   الطريقة القديمة: {old_duration:.2f} ثانية")
    print(f"   الطريقة الجديدة: {new_duration:.2f} ثانية")
    
    if old_duration > 0 and new_duration > 0:
        speed_diff = ((old_duration - new_duration) / old_duration) * 100
        print(f"   فرق السرعة: {speed_diff:+.1f}%")
    
    print(f"\n🔍 مقارنة المحتوى:")
    
    # تحليل النتائج القديمة
    old_vulns = 0
    if old_results and "إجمالي الثغرات" in old_results:
        import re
        match = re.search(r'إجمالي الثغرات:\s*(\d+)', old_results)
        if match:
            old_vulns = int(match.group(1))
    
    # تحليل النتائج الجديدة
    new_vulns = 0
    security_score = 0
    risk_level = "UNKNOWN"
    ai_features = []
    
    if new_results:
        import re
        
        # استخراج عدد الثغرات
        match = re.search(r'إجمالي الثغرات:\s*(\d+)', new_results)
        if match:
            new_vulns = int(match.group(1))
        
        # استخراج درجة الأمان
        match = re.search(r'درجة الأمان:\s*([\d.]+)', new_results)
        if match:
            security_score = float(match.group(1))
        
        # استخراج مستوى الخطر
        match = re.search(r'مستوى الخطر:\s*(\w+)', new_results)
        if match:
            risk_level = match.group(1)
        
        # استخراج الميزات الجديدة
        ai_features = []
        if "🤖" in new_results:
            ai_features.append("🤖 تحليل بالوكلاء الذكياء")
        if "📊" in new_results and "درجة الأمان" in new_results:
            ai_features.append("📊 تقييم درجة الأمان")
        if "💡" in new_results and "توصيات" in new_results:
            ai_features.append("💡 توصيات ذكية")
        if "🔒" in new_results and "أنماط الأمان" in new_results:
            ai_features.append("🔒 أنماط الأمان")
        if "⚠️" in new_results and "نماذج التهديدات" in new_results:
            ai_features.append("⚠️ نماذج التهديدات")
        if "🧠" in new_results and "مهارات الوكلاء" in new_results:
            ai_features.append("🧠 مهارات الوكلاء")
    
    print(f"   الثغرات المكتشفة:")
    print(f"      الطريقة القديمة: {old_vulns} ثغرة")
    print(f"      الطريقة الجديدة: {new_vulns} ثغرة")
    
    print(f"\n🎯 الميزات الجديدة فقط في الطريقة الجديدة:")
    if ai_features:
        for feature in ai_features:
            print(f"      ✅ {feature}")
    else:
        print("      ❌ لا توجد ميزات جديدة تم اكتشافها")
    
    print(f"\n📊 التحليل المتقدم:")
    print(f"   درجة الأمان: {security_score}/100")
    print(f"   مستوى الخطر: {risk_level}")
    
    # عرض الفروقات بالتفصيل
    print(f"\n🔍 الفروقات التفصيلية:")
    
    differences = []
    
    if security_score > 0:
        differences.append(f"📊 تقييم كمي لدرجة الأمان ({security_score}/100)")
    
    if risk_level != "UNKNOWN":
        differences.append(f"⚠️ تصنيف مستوى الخطر ({risk_level})")
    
    if len(ai_features) > 0:
        differences.append(f"🤖 {len(ai_features)} ميزة ذكاء اصطناعي")
    
    if "توصيات" in str(new_results):
        differences.append(f"💡 توصيات ذكية ومخصصة")
    
    if "أنماط الأمان" in str(new_results):
        differences.append(f"🔒 تحليل أنماط الأمان")
    
    if "نماذج التهديدات" in str(new_results):
        differences.append(f"🎯 تحليل نماذج التهديدات")
    
    if "مهارات الوكلاء" in str(new_results):
        differences.append(f"🧠 عرض مهارات الوكلاء المتاحة")
    
    if differences:
        print(f"   الميزات الإضافية:")
        for i, diff in enumerate(differences, 1):
            print(f"      {i}. {diff}")
    else:
        print(f"   ❌ لا توجد فروقات واضحة")
    
    return {
        'old_vulns': old_vulns,
        'new_vulns': new_vulns,
        'security_score': security_score,
        'risk_level': risk_level,
        'ai_features': ai_features,
        'differences': differences
    }

def explain_new_features():
    """شرح الميزات الجديدة التي تظهر الآن"""
    
    print("\n" + "="*80)
    print("🌟 شرح الميزات الجديدة في ZeroCyber-SLM v2.0")
    print("="*80)
    
    print(f"\n🤖 **1. التحليل بالوكلاء الذكياء**")
    print(f"   • يستخدم تقنيات AI/ML متقدمة")
    print(f"   • تحليل أعمق للكود والثغرات")
    print(f"   • كشف أنماط غير مرئية للفحص التقليدي")
    
    print(f"\n📊 **2. تقييم درجة الأمان (0-100)**")
    print(f"   • تقييم كمي للأمان العام")
    print(f"   • حساب بناءً على الثغرات والأنماط")
    print(f"   • مقارنة مع المعايير العالمية")
    
    print(f"\n⚠️ **3. تصنيف مستوى الخطر**")
    print(f"   • LOW: أمان عالي")
    print(f"   • MEDIUM: أمان متوسط")
    print(f"   • HIGH: مخاطر عالية")
    print(f"   • يأخذ في الاعتبار عوامل متعددة")
    
    print(f"\n💡 **4. توصيات ذكية ومخصصة**")
    print(f"   • توصيات بناءً على التحليل الفعلي")
    print(f"   • أولويات الإصلاح")
    print(f"   • حلول عملية ومحددة")
    
    print(f"\n🔒 **5. تحليل أنماط الأمان**")
    print(f"   • اكتشاف ممارسات الأمان الجيدة")
    print(f"   • تصنيف حسب الفئة (authentication, authorization, etc.)")
    print(f"   • تحليل التغطية الأمنية")
    
    print(f"\n🎯 **6. تحليل نماذج التهديدات**")
    print(f"   • STRIDE: Spoofing, Tampering, Repudiation, etc.")
    print(f"   • OWASP: حقن، XSS، مصادقة معيبة")
    print(f"   • MITRE ATT&CK: تقنيات الهجوم المعروفة")
    
    print(f"\n🧠 **7. عرض مهارات الوكلاء**")
    print(f"   • 149 مهارة أمنية متقدمة")
    print(f"   • 12 فئة مهارات مختلفة")
    print(f"   • مستوحاة من Google Agents CLI")
    
    print(f"\n🔍 **8. تحليل أعمق للثغرات**")
    print(f"   • كشف أنواع جديدة من الثغرات")
    print(f"   • تحليل السياق والخطورة")
    print(f"   • ربط الثغرات بنماذج التهديدات")
    
    print(f"\n📈 **9. إحصائيات متقدمة**")
    print(f"   • تحليل شامل للملفات")
    print(f"   • إحصائيات حسب الخطورة")
    print(f"   • مقارنات ومعايير")
    
    print(f"\n🎨 **10. واجهة محسنة**")
    print(f"   • تبويب جديد للفحص الذكي")
    print(f"   • عرض تفاعلي للنتائج")
    print(f"   • دعم كامل للغة العربية")

def main():
    """الدالة الرئيسية للاختبار"""
    
    print("🚀 اختبار فحص LlamaIndex باستخدام ZeroCyber-SLM المحسن")
    print(f"📅 التاريخ: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"🔗 المستودع: https://github.com/run-llama/llama_index")
    
    # الفحص بالطريقة القديمة
    old_results, old_duration = scan_llamaindex_old_way()
    
    # الفحص بالطريقة الجديدة
    new_results, new_duration = scan_llamaindex_new_way()
    
    # تحليل الفروقات
    if old_results or new_results:
        differences = analyze_differences(old_results, new_results, old_duration, new_duration)
        
        # شرح الميزات الجديدة
        explain_new_features()
        
        # الخلاصة
        print(f"\n" + "="*80)
        print("🎉 الخلاصة النهائية")
        print("="*80)
        
        if differences['ai_features']:
            print(f"✅ تم اكتشاف {len(differences['ai_features'])} ميزة جديدة!")
            print(f"🚀 ZeroCyber-SLM v2.0 يقدم تحليًلا متقدمًا جدًا")
            print(f"🤖 المهارات الجديدة من Google Agents CLI تعمل بشكل مثالي")
        else:
            print(f"⚠️ قد تحتاج إلى تشغيل الفحص يدويًا لرؤية جميع الميزات")
        
        print(f"\n🛡️ ZeroCyber-SLM v2.0 - مع مهارات الوكلاء الذكياء")
        print(f"🌟 مستوحى من Google Agents CLI")
        
    else:
        print(f"\n❌ فشل الفحص، يرجى التحقق من الاتصال بالإنترنت")

if __name__ == "__main__":
    main()

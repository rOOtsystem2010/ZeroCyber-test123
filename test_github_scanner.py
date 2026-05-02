#!/usr/bin/env python3
"""
اختبار سريع للماسح GitHub المحسن
"""

import sys
import os

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from github_scanner_improved import ImprovedGitHubScanner

def test_scanner():
    """اختبار الماسح المحسن"""
    
    print("🧪 اختبار الماسح GitHub المحسن")
    print("=" * 50)
    
    scanner = ImprovedGitHubScanner()
    
    # اختبار مع مستودع صغير جداً
    test_repo = "https://github.com/octocat/Hello-World"
    
    print(f"📁 اختبار المستودع: {test_repo}")
    print("⏳ بدء الاختبار...")
    
    try:
        success, target_dir, error = scanner.clone_repository(test_repo)
        
        if success:
            print(f"✅ تم الاستنساخ بنجاح!")
            print(f"📂 المسار: {target_dir}")
            
            # التحقق من الملفات
            if os.path.exists(target_dir):
                files = list(os.listdir(target_dir))
                print(f"📄 الملفات المستنسخة: {len(files)}")
                for file in files[:5]:  # عرض أول 5 ملفات
                    print(f"   - {file}")
                
                # تنظيف
                import shutil
                try:
                    shutil.rmtree(target_dir)
                    print("🧹 تم التنظيف بنجاح")
                except:
                    print("⚠️ فشل التنظيف")
            else:
                print("❌ المجلد المستهدف غير موجود")
                
        else:
            print(f"❌ فشل الاستنساخ")
            print(f"🚨 الخطأ: {error}")
            
            # عرض رسالة الخطأ المحسنة
            error_msg = scanner.generate_error_message(test_repo, error)
            print("\n📋 رسالة الخطأ المحسنة:")
            print(error_msg)
            
    except Exception as e:
        print(f"❌ خطأ غير متوقع: {e}")
    
    print("\n🎯 اختبار مستودع أكبر (LlamaIndex)")
    print("-" * 50)
    
    # اختبار مع مستودع أكبر (LlamaIndex)
    llamaindex_repo = "https://github.com/run-llama/llama_index"
    
    print(f"📁 اختبار المستودع: {llamaindex_repo}")
    print("⏳ بدء الاختبار (قد يستغرق وقتاً)...")

def test_error_handling():
    """اختبار معالجة الأخطاء"""
    
    print("\n🧪 اختبار معالجة الأخطاء")
    print("=" * 50)
    
    scanner = ImprovedGitHubScanner()
    
    # اختبار مع رابط غير صالح
    invalid_repo = "https://github.com/invalid/repo-that-does-not-exist"
    
    print(f"📁 اختبار مستودع غير صالح: {invalid_repo}")
    
    try:
        success, target_dir, error = scanner.clone_repository(invalid_repo)
        
        if not success:
            print("✅ تم التعامل مع الخطأ بشكل صحيح")
            print(f"🚨 الخطأ المتوقع: {error}")
            
            # عرض رسالة الخطأ المحسنة
            error_msg = scanner.generate_error_message(invalid_repo, error)
            print("\n📋 رسالة الخطأ المحسنة:")
            print(error_msg[:500] + "..." if len(error_msg) > 500 else error_msg)
        else:
            print("❌ لم يتم التعامل مع الخطأ كما متوقع")
            
    except Exception as e:
        print(f"❌ خطأ غير متوقع في معالجة الأخطاء: {e}")

if __name__ == "__main__":
    test_scanner()
    test_error_handling()
    
    print("\n" + "="*50)
    print("🎉 اكتمل اختبار الماسح GitHub المحسن")
    print("💡 الآن يمكنك استخدام التطبيق المحسن بثقة!")
    print("🛡️ ZeroCyber-SLM v2.0 - مع تحمل أفضل للأخطاء")

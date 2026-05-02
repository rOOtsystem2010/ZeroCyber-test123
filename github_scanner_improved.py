#!/usr/bin/env python3
"""
وحدة محسنة لفحص مستودعات GitHub مع تحمل أفضل للأخطاء
"""

import os
import subprocess
import time
import logging
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger("ZeroCyber.GitHubScanner")


class ImprovedGitHubScanner:
    """ماسح GitHub محسن مع تحمل أفضل للأخطاء"""
    
    def __init__(self, timeout_shallow: int = 180, timeout_full: int = 300):
        self.timeout_shallow = timeout_shallow
        self.timeout_full = timeout_full
    
    def clone_repository(self, repo_url: str, github_token: str = "", target_dir: str = "temp_github_scan") -> Tuple[bool, str, str]:
        """
        استنساخ المستودع مع عدة محاولات وتحمل الأخطاء
        
        Returns:
            Tuple[bool, str, str]: (success, target_dir, error_message)
        """
        
        # تنظيف المجلد المؤقت إذا كان موجوداً
        if os.path.exists(target_dir):
            import shutil
            try:
                shutil.rmtree(target_dir)
            except Exception as e:
                logger.warning(f"فشل تنظيف المجلد المؤقت: {e}")
        
        # قائمة المحاولات بالترتيب
        attempts = [
            {
                "name": "استنساخ ضحل (shallow)",
                "command": ["git", "clone", "--depth", "1", "--no-single-branch", repo_url, target_dir],
                "timeout": self.timeout_shallow
            },
            {
                "name": "استنساخ كامل",
                "command": ["git", "clone", repo_url, target_dir],
                "timeout": self.timeout_full
            }
        ]
        
        # إضافة محاولة باستخدام Token إذا توفر
        if github_token.strip():
            if repo_url.startswith("https://github.com/"):
                tokenized_url = repo_url.replace("https://github.com/", f"https://{github_token}@github.com/")
            else:
                tokenized_url = repo_url
            
            attempts.insert(1, {
                "name": "استنساخ ضحل باستخدام Token",
                "command": ["git", "clone", "--depth", "1", "--no-single-branch", tokenized_url, target_dir],
                "timeout": self.timeout_shallow
            })
        
        # تنفيذ المحاولات
        for i, attempt in enumerate(attempts, 1):
            try:
                logger.info(f"المحاولة {i}: {attempt['name']} من: {repo_url}")
                
                result = subprocess.run(
                    attempt['command'],
                    capture_output=True,
                    text=True,
                    timeout=attempt['timeout'],
                    check=False
                )
                
                if result.returncode == 0:
                    logger.info(f"✅ تم {attempt['name']} بنجاح")
                    return True, target_dir, ""
                else:
                    logger.warning(f"❌ فشل {attempt['name']}: {result.stderr}")
                    if i < len(attempts):
                        continue  # جرب المحاولة التالية
                    else:
                        return False, "", result.stderr
                        
            except subprocess.TimeoutExpired:
                error_msg = f"انتهت مهلة {attempt['name']} ({attempt['timeout']} ثانية)"
                logger.warning(error_msg)
                if i < len(attempts):
                    continue  # جرب المحاولة التالية
                else:
                    return False, "", error_msg
                    
            except Exception as e:
                error_msg = f"خطأ غير متوقع في {attempt['name']}: {str(e)}"
                logger.warning(error_msg)
                if i < len(attempts):
                    continue  # جرب المحاولة التالية
                else:
                    return False, "", error_msg
        
        return False, "", "فشلت جميع محاولات الاستنساخ"
    
    def get_repository_info(self, repo_url: str) -> dict:
        """الحصول على معلومات أساسية عن المستودع"""
        
        info = {
            "url": repo_url,
            "name": repo_url.split('/')[-1] if repo_url.endswith('/') else repo_url.split('/')[-1],
            "owner": repo_url.split('/')[-2] if '/' in repo_url else "unknown",
            "size_estimate": "unknown"
        }
        
        return info
    
    def generate_error_message(self, repo_url: str, error: str) -> str:
        """توليد رسالة خطأ مفصلة"""
        
        return f"""
❌ فشل استنساخ المستودع: {repo_url}

**الخطأ:** {error}

**الحلول المقترحة:**
1. 🔗 تحقق من صحة رابط المستودع
2. 🌐 تحقق من اتصالك بالإنترنت
3. 🔑 أضف GitHub Token للوصول الخاص
4. 📦 حاول استنساخ مستودع أصغر
5. 🔄 جرب مرة أخرى بعد وقت قصير
6. 🚫 تحقق من أن المستودع ليس خاصاً
7. 💾 تأكد من وجود مساحة كافية على القرص

**ملاحظات هامة:**
- المستودعات الكبيرة قد تحتاج إلى وقت أطول للتحميل
- المستودعات الخاصة تتطلب GitHub Token
- قد تكون هناك مشاكل في الشبكة أو Firewall

**بدائل:**
- 📁 استخدم الفحص المحلي إذا كان المشروع على جهازك
- 🌐 جرب مستودعاً أصغر للاختبار
- 📥 قم بتنزيل المستودع يدوياً ثم استخدم الفحص المحلي
"""


def test_github_scanner():
    """اختبار الماسح المحسن"""
    
    scanner = ImprovedGitHubScanner()
    
    # اختبار مع مستودع صغير
    test_repo = "https://github.com/octocat/Hello-World"
    
    print("🧪 اختبار الماسح المحسن")
    print(f"📁 اختبار المستودع: {test_repo}")
    
    success, target_dir, error = scanner.clone_repository(test_repo)
    
    if success:
        print(f"✅ تم الاستنساخ بنجاح في: {target_dir}")
        
        # تنظيف
        import shutil
        try:
            shutil.rmtree(target_dir)
            print("🧹 تم التنظيف")
        except:
            pass
    else:
        print(f"❌ فشل الاستنساخ: {error}")
        
        # عرض رسالة الخطأ المحسنة
        error_msg = scanner.generate_error_message(test_repo, error)
        print(error_msg)


if __name__ == "__main__":
    test_github_scanner()

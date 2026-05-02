#!/usr/bin/env python3
"""
التحقق من نتائج فحص مستودع ONNX
"""

import sys
import os
import time
import subprocess
from datetime import datetime

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from security_scanner import SecurityScanner
from report_generator import ReportGenerator

def verify_onnx_scan():
    """التحقق من فحص ONNX باستخدام أدوات متعددة"""
    
    print("🔍 التحقق من نتائج فحص ONNX")
    print("=" * 50)
    
    # إعدادات صارمة للكشف الدقيق
    config = Config(
        max_files=1000,  # زيادة عدد الملفات
        max_file_size=2_000_000,  # 2MB
        timeout=600,  # 10 دقائق
        workers=8,
        strict_mode=True,  # وضع صارم
        enable_bandit=True,
        enable_semgrep=True,
        enable_safety=True
    )
    
    # مسار المستودع المؤقت
    temp_dir = "temp_onnx_verification"
    
    try:
        # استنساخ المستودع
        print("📥 استنساخ مستودع ONNX...")
        
        clone_result = subprocess.run([
            "git", "clone", 
            "https://github.com/onnx/onnx.git", 
            temp_dir
        ], capture_output=True, text=True, timeout=300)
        
        if clone_result.returncode != 0:
            print(f"❌ فشل استنساخ المستودع: {clone_result.stderr}")
            return
        
        print("✅ تم استنساخ المستودع بنجاح")
        
        # فحص عدد الملفات الفعلي
        python_files = []
        for root, dirs, files in os.walk(temp_dir):
            for file in files:
                if file.endswith('.py'):
                    python_files.append(os.path.join(root, file))
        
        print(f"📊 إجمالي ملفات Python: {len(python_files)}")
        
        # الفحص باستخدام ZeroCyber
        print("\n🔍 الفحص باستخدام ZeroCyber-SLM...")
        start_time = time.time()
        
        scanner = SecurityScanner(config)
        findings = scanner.scan_directory(temp_dir)
        
        duration = time.time() - start_time
        
        print(f"⏱️ اكتمل الفحص في {duration:.2f} ثانية")
        print(f"📊 تم العثور على {len(findings)} ثغرة")
        
        # إحصائيات
        critical_count = len([f for f in findings if f.get('severity') == 'CRITICAL'])
        high_count = len([f for f in findings if f.get('severity') == 'HIGH'])
        medium_count = len([f for f in findings if f.get('severity') == 'MEDIUM'])
        low_count = len([f for f in findings if f.get('severity') == 'LOW'])
        
        print(f"\n📈 إحصائيات الثغرات:")
        print(f"   🔴 حرجة: {critical_count}")
        print(f"   🟠 عالية: {high_count}")
        print(f"   🟡 متوسطة: {medium_count}")
        print(f"   🟢 منخفضة: {low_count}")
        
        # الفحص باستخدام Bandit مباشرة
        print(f"\n🛡️ الفحص باستخدام Bandit مباشرة...")
        try:
            bandit_result = subprocess.run([
                "bandit", "-r", temp_dir, "-f", "json"
            ], capture_output=True, text=True, timeout=300)
            
            if bandit_result.returncode == 0 or bandit_result.returncode == 1:
                import json
                bandit_data = json.loads(bandit_result.stdout)
                bandit_findings = bandit_data.get('results', [])
                print(f"📊 Bandit وجد {len(bandit_findings)} ثغرة")
            else:
                print(f"❌ خطأ في Bandit: {bandit_result.stderr}")
        except Exception as e:
            print(f"❌ خطأ في تشغيل Bandit: {e}")
        
        # الفحص باستخدام Semgrep مباشرة
        print(f"\n🔍 الفحص باستخدام Semgrep مباشرة...")
        try:
            semgrep_result = subprocess.run([
                "semgrep", "--config=auto", "--json", temp_dir
            ], capture_output=True, text=True, timeout=300)
            
            if semgrep_result.returncode == 0:
                import json
                semgrep_data = json.loads(semgrep_result.stdout)
                semgrep_findings = semgrep_data.get('results', [])
                print(f"📊 Semgrep وجد {len(semgrep_findings)} ثغرة")
            else:
                print(f"❌ خطأ في Semgrep: {semgrep_result.stderr}")
        except Exception as e:
            print(f"❌ خطأ في تشغيل Semgrep: {e}")
        
        # عرض أهم النتائج
        if findings:
            print(f"\n🔍 أهم 10 ثغرات من ZeroCyber:")
            print("-" * 50)
            
            top_findings = sorted(findings, key=lambda x: (
                x.get('severity') == 'CRITICAL',
                x.get('severity') == 'HIGH',
                x.get('severity') == 'MEDIUM'
            ), reverse=True)[:10]
            
            for i, finding in enumerate(top_findings, 1):
                severity_icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(finding.get('severity'), '⚪')
                print(f"{i}. {severity_icon} {finding.get('type', 'Unknown')} - {finding.get('severity', 'Unknown')}")
                print(f"   📁 الملف: {finding.get('file', 'N/A')}")
                print(f"   📍 السطر: {finding.get('line', 'N/A')}")
                print(f"   📝 الوصف: {finding.get('description', 'N/A')}")
                if finding.get('tool'):
                    print(f"   🛠️ الأداة: {finding.get('tool')}")
                print()
        
        # تحليل الأنواع
        print("📊 تحليل أنواع الثغرات:")
        print("-" * 30)
        
        vulnerability_types = {}
        for finding in findings:
            vuln_type = finding.get('type', 'Unknown')
            vulnerability_types[vuln_type] = vulnerability_types.get(vuln_type, 0) + 1
        
        for vuln_type, count in sorted(vulnerability_types.items(), key=lambda x: x[1], reverse=True):
            print(f"   {vuln_type}: {count}")
        
        # حفظ التقرير
        if findings:
            scan_info = {
                'path': 'https://github.com/onnx/onnx',
                'files_scanned': len(python_files),
                'duration': f"{duration:.2f} ثانية",
                'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
            }
            
            reporter = ReportGenerator(config)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            report_path = f"onnx_verification_report_{timestamp}.html"
            
            if reporter.save_report(findings, scan_info, report_path):
                print(f"\n📄 تم حفظ التقرير في: {report_path}")
        
        return findings, len(python_files)
        
    except Exception as e:
        print(f"❌ حدث خطأ: {e}")
        return None, 0
    
    finally:
        # تنظيف الملفات المؤقتة
        if os.path.exists(temp_dir):
            import shutil
            try:
                shutil.rmtree(temp_dir)
                print("🧹 تم تنظيف الملفات المؤقتة")
            except Exception as e:
                print(f"⚠️ خطأ في التنظيف: {e}")

if __name__ == "__main__":
    findings, file_count = verify_onnx_scan()
    
    if findings is not None:
        print(f"\n✅ اكتمل التحقق!")
        print(f"📊 إجمالي الثغرات: {len(findings)}")
        print(f"📁 الملفات التي تم فحصها: {file_count}")
        
        if len(findings) == 0:
            print("\n🎉 نتيجة مدهشة! ONNX حقاً آمن جداً!")
            print("💡 هذا يدل على جودة الكود العالية جداً في Microsoft ONNX")
        else:
            print(f"\n📋 تم العثور على {len(findings)} ثغرة")
    else:
        print("\n❌ فشل التحقق")

#!/usr/bin/env python3
"""
اختبار فحص مستودع Google Magika باستخدام ZeroCyber-SLM
"""

import sys
import os
import time
from datetime import datetime

# إضافة المسار الحالي للـ Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from security_scanner import SecurityScanner
from report_generator import ReportGenerator

def test_magika_scan():
    """اختبار فحص مستودع Google Magika"""
    
    print("🚀 بدء اختبار فحص Google Magika")
    print("=" * 50)
    
    # إنشاء الإعدادات
    config = Config(
        max_files=500,  # تحديد عدد الملفات للسرعة
        max_file_size=1_000_000,  # 1MB
        timeout=300,  # 5 دقائق
        workers=6
    )
    
    # إنشاء المحلل والتقارير
    scanner = SecurityScanner(config)
    reporter = ReportGenerator(config)
    
    # مسار المستودع المؤقت
    temp_dir = "temp_magika_scan"
    
    try:
        # استنساخ المستودع
        print("📥 استنساخ مستودع Google Magika...")
        
        # استخدام git لاستنساخ المستودع
        import subprocess
        clone_result = subprocess.run([
            "git", "clone", 
            "https://github.com/google/magika.git", 
            temp_dir
        ], capture_output=True, text=True, timeout=120)
        
        if clone_result.returncode != 0:
            print(f"❌ فشل استنساخ المستودع: {clone_result.stderr}")
            return
        
        print("✅ تم استنساخ المستودع بنجاح")
        
        # بدء الفحص
        print("🔍 بدء فحص الأمان...")
        start_time = time.time()
        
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
        
        # إنشاء التقرير
        scan_info = {
            'path': 'https://github.com/google/magika',
            'files_scanned': len([f for f in os.listdir(temp_dir) if f.endswith('.py')]),
            'duration': f"{duration:.2f} ثانية",
            'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
        }
        
        # حفظ التقرير
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_path = f"magika_security_report_{timestamp}.html"
        
        if reporter.save_report(findings, scan_info, report_path):
            print(f"\n📄 تم حفظ التقرير في: {report_path}")
        
        # عرض أهم 10 ثغرات
        print(f"\n🔍 أهم 10 ثغرات:")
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
        
        return findings, report_path
        
    except Exception as e:
        print(f"❌ حدث خطأ: {e}")
        return None, None
    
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
    findings, report_path = test_magika_scan()
    
    if findings:
        print(f"\n✅ اكتمل الاختبار بنجاح!")
        print(f"📊 إجمالي الثغرات: {len(findings)}")
        if report_path:
            print(f"📄 التقرير: {report_path}")
    else:
        print("\n❌ فشل الاختبار")

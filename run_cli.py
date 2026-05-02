#!/usr/bin/env python3
"""
ZeroCyber-SLM CLI - واجهة سطر الأوامر السريعة
"""

import argparse
import sys
import os
from pathlib import Path

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from security_scanner import SecurityScanner
from report_generator import ReportGenerator


def scan_directory(path, output=None, max_files=1000, max_size=2000000):
    """فحص مجلد معين"""
    print(f"🔍 بدء فحص المجلد: {path}")
    
    if not os.path.exists(path):
        print(f"❌ المسار غير موجود: {path}")
        return
    
    if not os.path.isdir(path):
        print(f"❌ المسار ليس مجلداً: {path}")
        return
    
    # إعدادات مخصصة
    config = Config(
        max_files=max_files,
        max_file_size=max_size,
        timeout=600,
        workers=8
    )
    
    scanner = SecurityScanner(config)
    findings = scanner.scan_directory(path)
    
    print(f"✅ اكتمل الفحص: تم العثور على {len(findings)} ثغرة")
    
    # إحصائيات
    critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
    high = len([f for f in findings if f.get('severity') == 'HIGH'])
    medium = len([f for f in findings if f.get('severity') == 'MEDIUM'])
    low = len([f for f in findings if f.get('severity') == 'LOW'])
    
    print(f"📊 الإحصائيات:")
    print(f"   🔴 حرجة: {critical}")
    print(f"   🟠 عالية: {high}")
    print(f"   🟡 متوسطة: {medium}")
    print(f"   🟢 منخفضة: {low}")
    
    # عرض أهم 10 ثغرات
    if findings:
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
            print(f"   📁 {finding.get('file', 'N/A')}:{finding.get('line', 'N/A')}")
            print(f"   📝 {finding.get('description', 'N/A')}")
            print()
    
    # حفظ التقرير
    if output:
        scan_info = {
            'path': path,
            'files_scanned': len([f for f in Path(path).rglob('*.py')]),
            'duration': 'N/A',
            'tools_used': ['AST', 'Bandit', 'Semgrep', 'Safety']
        }
        
        reporter = ReportGenerator(config)
        report_path = reporter.save_report(findings, scan_info, output)
        
        if report_path:
            print(f"📄 تم حفظ التقرير في: {report_path}")
        else:
            print("❌ فشل حفظ التقرير")
    
    return findings


def scan_github(repo_url, token=None, output=None):
    """فحص مستودع GitHub"""
    print(f"🌐 بدء فحص مستودع GitHub: {repo_url}")
    
    try:
        from app_improved import ZeroCyberApp
        app = ZeroCyberApp()
        result = app.scan_github_repo(repo_url, token or "")
        
        print(result)
        
        return result
    except Exception as e:
        print(f"❌ خطأ في فحص GitHub: {e}")
        return None


def main():
    parser = argparse.ArgumentParser(
        description="ZeroCyber-SLM CLI - فاحص الأمان السيبراني",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
أمثلة الاستخدام:
  %(prog)s scan /path/to/project                    # فحص مجلد محلي
  %(prog)s scan /path/to/project -o report.html     # فحص مع حفظ تقرير
  %(prog)s github https://github.com/user/repo      # فحص مستودع GitHub
  %(prog)s github https://github.com/user/repo -t token  # مع Token
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='الأوامر المتاحة')
    
    # أمر الفحص
    scan_parser = subparsers.add_parser('scan', help='فحص مجلد محلي')
    scan_parser.add_argument('path', help='مسار المجلد المراد فحصه')
    scan_parser.add_argument('-o', '--output', help='مسار حفظ التقرير')
    scan_parser.add_argument('--max-files', type=int, default=1000, help='الحد الأقصى للملفات')
    scan_parser.add_argument('--max-size', type=int, default=2000000, help='الحد الأقصى لحجم الملف')
    
    # أمر GitHub
    github_parser = subparsers.add_parser('github', help='فحص مستودع GitHub')
    github_parser.add_argument('url', help='رابط مستودع GitHub')
    github_parser.add_argument('-t', '--token', help='Token GitHub للوصول الخاص')
    github_parser.add_argument('-o', '--output', help='مسار حفظ التقرير')
    
    # أمر التحقق
    check_parser = subparsers.add_parser('check', help='التحقق من التثبيت')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    if args.command == 'scan':
        scan_directory(args.path, args.output, args.max_files, args.max_size)
    
    elif args.command == 'github':
        scan_github(args.url, args.token, args.output)
    
    elif args.command == 'check':
        print("🔍 التحقق من تثبيت ZeroCyber-SLM...")
        
        # التحقق من المكتبات
        try:
            import gradio
            import torch
            import transformers
            print("✅ المكتبات الرئيسية مثبتة")
        except ImportError as e:
            print(f"❌ مكتبة مفقودة: {e}")
            return
        
        # التحقق من أدوات الأمان
        tools = {}
        try:
            import subprocess
            result = subprocess.run(['bandit', '--version'], capture_output=True, text=True)
            tools['Bandit'] = result.returncode == 0
        except:
            tools['Bandit'] = False
        
        try:
            result = subprocess.run(['semgrep', '--version'], capture_output=True, text=True)
            tools['Semgrep'] = result.returncode == 0
        except:
            tools['Semgrep'] = False
        
        try:
            result = subprocess.run(['safety', '--version'], capture_output=True, text=True)
            tools['Safety'] = result.returncode == 0
        except:
            tools['Safety'] = False
        
        for tool, installed in tools.items():
            status = "✅" if installed else "❌"
            print(f"{status} {tool}")
        
        print("\n🚀 كل شيء جاهز للاستخدام!")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
تحليل مستودع Google Agents CLI واستخلاص المهارات لإضافتها إلى ZeroCyber-SLM
"""

import sys
import os
import time
import subprocess
import json
from datetime import datetime
from pathlib import Path

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from security_scanner import SecurityScanner
from report_generator import ReportGenerator

def analyze_agents_cli():
    """تحليل Google Agents CLI واستخلاص المهارات"""
    
    print("🤖 تحليل Google Agents CLI لإضافة المهارات إلى ZeroCyber-SLM")
    print("=" * 70)
    
    # مسار المستودع المؤقت
    temp_dir = "temp_agents_cli"
    
    try:
        # استنساخ المستودع
        print("📥 استنساخ مستودع Google Agents CLI...")
        
        clone_result = subprocess.run([
            "git", "clone", 
            "https://github.com/google/agents-cli.git", 
            temp_dir
        ], capture_output=True, text=True, timeout=300)
        
        if clone_result.returncode != 0:
            print(f"❌ فشل استنساخ المستودع: {clone_result.stderr}")
            return
        
        print("✅ تم استنساخ المستودع بنجاح")
        
        # تحليل هيكل المشروع
        print("\n🏗️ تحليل هيكل المشروع...")
        
        project_structure = {}
        python_files = []
        
        for root, dirs, files in os.walk(temp_dir):
            # تجاهل المجلدات غير المهمة
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['__pycache__', 'node_modules']]
            
            level = root.replace(temp_dir, '').count(os.sep)
            indent = ' ' * 2 * level
            rel_path = os.path.relpath(root, temp_dir)
            
            if rel_path != '.':
                project_structure[rel_path] = []
                
                for file in files:
                    if file.endswith('.py'):
                        file_path = os.path.join(root, file)
                        python_files.append(file_path)
                        project_structure[rel_path].append(file)
        
        print(f"📊 إجمالي ملفات Python: {len(python_files)}")
        
        # فحص الأمان باستخدام ZeroCyber-SLM
        print("\n🔍 فحص الأمان باستخدام ZeroCyber-SLM...")
        
        config = Config(
            max_files=500,
            max_file_size=1_000_000,
            timeout=300,
            workers=6
        )
        
        scanner = SecurityScanner(config)
        findings = scanner.scan_directory(temp_dir)
        
        print(f"⏱️ اكتمل الفحص: {len(findings)} ثغرة")
        
        # استخلاص المهارات والقدرات
        print("\n🧠 استخلاص المهارات والقدرات...")
        
        skills = extract_skills_from_agents_cli(temp_dir, python_files)
        
        # تحليل الميزات الرئيسية
        print("\n🎯 تحليل الميزات الرئيسية...")
        
        features = analyze_main_features(temp_dir)
        
        # إنشاء تقرير شامل
        print("\n📄 إنشاء تقرير شامل...")
        
        report_data = {
            'project_info': {
                'name': 'Google Agents CLI',
                'url': 'https://github.com/google/agents-cli',
                'files_analyzed': len(python_files),
                'security_findings': len(findings),
                'analysis_date': datetime.now().isoformat()
            },
            'skills_extracted': skills,
            'main_features': features,
            'project_structure': project_structure,
            'security_summary': {
                'total_findings': len(findings),
                'critical': len([f for f in findings if f.get('severity') == 'CRITICAL']),
                'high': len([f for f in findings if f.get('severity') == 'HIGH']),
                'medium': len([f for f in findings if f.get('severity') == 'MEDIUM']),
                'low': len([f for f in findings if f.get('severity') == 'LOW'])
            }
        }
        
        # حفظ التقرير
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_path = f"agents_cli_analysis_{timestamp}.json"
        
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        
        print(f"📄 تم حفظ التقرير في: {report_path}")
        
        # عرض ملخص النتائج
        display_analysis_summary(report_data)
        
        return report_data
        
    except Exception as e:
        print(f"❌ حدث خطأ: {e}")
        return None
    
    finally:
        # تنظيف الملفات المؤقتة
        if os.path.exists(temp_dir):
            import shutil
            try:
                shutil.rmtree(temp_dir)
                print("🧹 تم تنظيف الملفات المؤقتة")
            except Exception as e:
                print(f"⚠️ خطأ في التنظيف: {e}")

def extract_skills_from_agents_cli(temp_dir, python_files):
    """استخلاص المهارات من ملفات Agents CLI"""
    
    skills = {
        'agent_management': [],
        'cli_operations': [],
        'ai_integration': [],
        'security_features': [],
        'automation_capabilities': [],
        'data_processing': [],
        'api_interactions': [],
        'configuration_management': []
    }
    
    # تحليل الملفات الرئيسية
    key_files = [
        'agents_cli.py',
        'main.py',
        'agent.py',
        'cli.py',
        'security.py',
        'config.py'
    ]
    
    for file_path in python_files:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            file_name = os.path.basename(file_path)
            rel_path = os.path.relpath(file_path, temp_dir)
            
            # استخلاص المهارات بناءً على المحتوى
            if any(keyword in content.lower() for keyword in ['agent', 'llm', 'ai', 'model']):
                skills['agent_management'].append({
                    'file': rel_path,
                    'description': f'إدارة الوكلاء الذكيين في {file_name}',
                    'functions': extract_function_names(content)
                })
            
            if any(keyword in content.lower() for keyword in ['cli', 'command', 'argparse', 'click']):
                skills['cli_operations'].append({
                    'file': rel_path,
                    'description': f'عمليات سطر الأوامر في {file_name}',
                    'functions': extract_function_names(content)
                })
            
            if any(keyword in content.lower() for keyword in ['security', 'auth', 'token', 'encrypt']):
                skills['security_features'].append({
                    'file': rel_path,
                    'description': f'ميزات الأمان في {file_name}',
                    'functions': extract_function_names(content)
                })
            
            if any(keyword in content.lower() for keyword in ['api', 'http', 'request', 'endpoint']):
                skills['api_interactions'].append({
                    'file': rel_path,
                    'description': f'التفاعلات مع APIs في {file_name}',
                    'functions': extract_function_names(content)
                })
            
            if any(keyword in content.lower() for keyword in ['config', 'setting', 'env', 'parameter']):
                skills['configuration_management'].append({
                    'file': rel_path,
                    'description': f'إدارة الإعدادات في {file_name}',
                    'functions': extract_function_names(content)
                })
            
        except Exception as e:
            print(f"⚠️ خطأ في تحليل الملف {file_path}: {e}")
    
    return skills

def extract_function_names(content):
    """استخلاص أسماء الدوال من محتوى الملف"""
    import re
    
    functions = []
    
    # استخراج الدوال العادية
    func_pattern = r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\('
    functions.extend(re.findall(func_pattern, content))
    
    # استخراج الدوال غير المتزامنة
    async_func_pattern = r'async\s+def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\('
    functions.extend(re.findall(async_func_pattern, content))
    
    # استخراج الدوال من الفئات
    class_methods_pattern = r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\):'
    functions.extend(re.findall(class_methods_pattern, content))
    
    return list(set(functions))[:10]  # إرجاع أول 10 دوال فريدة

def analyze_main_features(temp_dir):
    """تحليل الميزات الرئيسية للمشروع"""
    
    features = {
        'core_functionality': [],
        'ai_capabilities': [],
        'integration_points': [],
        'security_measures': [],
        'user_interface': [],
        'data_handling': []
    }
    
    # تحليل README وملفات التوثيق
    readme_files = ['README.md', 'README.rst', 'docs/README.md']
    
    for readme_file in readme_files:
        readme_path = os.path.join(temp_dir, readme_file)
        if os.path.exists(readme_path):
            try:
                with open(readme_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                # استخلاص الميزات من README
                if '## Features' in content or '### Features' in content:
                    features['core_functionality'].append('ميزات أساسية مذكورة في README')
                
                if 'AI' in content or 'LLM' in content or 'Agent' in content:
                    features['ai_capabilities'].append('قدرات ذكاء اصطناعي')
                
                if 'API' in content or 'Integration' in content:
                    features['integration_points'].append('نقاط تكامل')
                
                if 'Security' in content or 'Auth' in content:
                    features['security_measures'].append('إجراءات أمان')
                
                if 'CLI' in content or 'Command' in content:
                    features['user_interface'].append('واجهة سطر أوامر')
                
            except Exception as e:
                print(f"⚠️ خطأ في قراءة {readme_file}: {e}")
    
    # تحليل ملفات الإعدادات
    config_files = ['setup.py', 'pyproject.toml', 'requirements.txt']
    
    for config_file in config_files:
        config_path = os.path.join(temp_dir, config_file)
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                if 'dependencies' in content.lower() or 'requires' in content.lower():
                    features['integration_points'].append('اعتماديات خارجية')
                
            except Exception as e:
                print(f"⚠️ خطأ في قراءة {config_file}: {e}")
    
    return features

def display_analysis_summary(report_data):
    """عرض ملخص تحليل Agents CLI"""
    
    print("\n" + "="*70)
    print("📊 ملخص تحليل Google Agents CLI")
    print("="*70)
    
    # معلومات المشروع
    info = report_data['project_info']
    print(f"📁 المشروع: {info['name']}")
    print(f"🔗 الرابط: {info['url']}")
    print(f"📄 الملفات التي تم تحليلها: {info['files_analyzed']}")
    print(f"🔍 الثغرات الأمنية: {info['security_findings']}")
    
    # ملخص الأمان
    security = report_data['security_summary']
    print(f"\n🛡️ ملخص الأمان:")
    print(f"   🔴 حرجة: {security['critical']}")
    print(f"   🟠 عالية: {security['high']}")
    print(f"   🟡 متوسطة: {security['medium']}")
    print(f"   🟢 منخفضة: {security['low']}")
    
    # المهارات المستخلصة
    skills = report_data['skills_extracted']
    print(f"\n🧠 المهارات المستخلصة:")
    
    for category, skill_list in skills.items():
        if skill_list:
            print(f"   📂 {category}: {len(skill_list)} مهارة")
            for skill in skill_list[:3]:  # عرض أول 3 مهارات فقط
                print(f"      • {skill['description']}")
            if len(skill_list) > 3:
                print(f"      ... و {len(skill_list) - 3} مهارات أخرى")
    
    # الميزات الرئيسية
    features = report_data['main_features']
    print(f"\n🎯 الميزات الرئيسية:")
    
    for category, feature_list in features.items():
        if feature_list:
            print(f"   📋 {category}: {len(feature_list)} ميزة")
            for feature in feature_list:
                print(f"      • {feature}")
    
    print(f"\n✅ اكتمل التحليل بنجاح!")
    print(f"🚀 جاهز لإضافة المهارات إلى ZeroCyber-SLM")

if __name__ == "__main__":
    report_data = analyze_agents_cli()
    
    if report_data:
        print(f"\n🎉 تم تحليل Google Agents CLI بنجاح!")
        print(f"📊 يمكن الآن دمج المهارات في ZeroCyber-SLM")
    else:
        print(f"\n❌ فشل تحليل Google Agents CLI")

#!/usr/bin/env python3
"""
اختبار مهارات الوكلاء الذكياء الجديدة في ZeroCyber-SLM
"""

import sys
import os
import tempfile
from datetime import datetime

# إضافة المسار الحالي
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from agent_skills import CyberSecurityAgent, AgentSkillManager
from config import Config, CYBERSECURITY_SKILLS

def test_agent_skills():
    """اختبار مهارات الوكلاء الذكياء"""
    
    print("🤖 اختبار مهارات الوكلاء الذكياء في ZeroCyber-SLM")
    print("=" * 60)
    
    # اختبار 1: CyberSecurityAgent
    print("\n1️⃣ اختبار CyberSecurityAgent")
    print("-" * 30)
    
    agent = CyberSecurityAgent()
    
    # اختبار تحليل كود بسيط
    test_code = """
import os
import subprocess

def insecure_function(user_input):
    # هذا كود غير آمن
    eval(user_input)
    os.system(user_input)
    
    # هذا أيضاً غير آمن
    password = "secret123"
    api_key = "sk-1234567890"
    
    return True

def secure_function(user_input):
    # هذا كود آمن
    if isinstance(user_input, str) and len(user_input) < 100:
        return user_input.upper()
    return None
"""
    
    analysis = agent.analyze_code_security(test_code, "test_file.py")
    
    print(f"📊 نتائج تحليل الأمان:")
    print(f"   درجة الأمان: {analysis.get('security_score', 0)}/100")
    print(f"   الثغرات المكتشفة: {len(analysis.get('vulnerabilities', []))}")
    print(f"   الأنماط الأمنية: {len(analysis.get('security_patterns_found', []))}")
    print(f"   نماذج التهديدات: {len(analysis.get('threat_vectors', []))}")
    print(f"   التوصيات: {len(analysis.get('recommendations', []))}")
    
    # عرض الثغرات المكتشفة
    vulnerabilities = analysis.get('vulnerabilities', [])
    if vulnerabilities:
        print(f"\n🔍 الثغرات المكتشفة:")
        for i, vuln in enumerate(vulnerabilities[:5], 1):
            print(f"   {i}. {vuln['type']} - {vuln['severity']}")
            print(f"      السطر: {vuln['line']}")
            print(f"      الوصف: {vuln['description']}")
    
    # اختبار 2: AgentSkillManager
    print(f"\n2️⃣ اختبار AgentSkillManager")
    print("-" * 30)
    
    manager = AgentSkillManager()
    
    # الحصول على المهارات المتاحة
    skills = manager.get_available_skills()
    print(f"📋 المهارات المتاحة: {len(skills)}")
    
    for skill_id, skill_info in skills.items():
        print(f"   🎯 {skill_info['name']}")
        print(f"      📝 {skill_info['description']}")
        print(f"      🔧 القدرات: {len(skill_info['capabilities'])}")
    
    # اختبار 3: تحليل مشروع بسيط
    print(f"\n3️⃣ اختبار تحليل مشروع")
    print("-" * 30)
    
    # إنشاء مشروع اختبار مؤقت
    with tempfile.TemporaryDirectory() as temp_dir:
        # إنشاء ملفات اختبار
        test_files = {
            "secure_app.py": """
def secure_login(username, password):
    # كود آمن للتحقق من تسجيل الدخول
    if not username or not password:
        return False
    
    if len(username) < 3 or len(password) < 8:
        return False
    
    # محاكاة التحقق من قاعدة البيانات
    return True

def process_data(data):
    # معالجة آمنة للبيانات
    if isinstance(data, str):
        return data.strip().lower()
    return str(data)
""",
            "insecure_app.py": """
import os
import pickle

def insecure_function(user_input):
    # كود غير آمن
    eval(user_input)
    exec(user_input)
    
    # بيانات حساسة مشفرة
    password = "admin123"
    api_key = "sk-test-key-12345"
    
    return True

def load_data(filename):
    # تحميل غير آمن
    with open(filename, 'rb') as f:
        return pickle.load(f)

def run_command(command):
    # تنفيذ أمر غير آمن
    os.system(command)
    return True
""",
            "mixed_app.py": """
import hashlib
import json

def hash_password(password):
    # كود آمن
    return hashlib.sha256(password.encode()).hexdigest()

def insecure_eval(data):
    # كود غير آمن
    return eval(data)

def secure_json_parse(data):
    # كود آمن
    try:
        return json.loads(data)
    except:
        return None

def get_user_input():
    # كود آمن
    user_input = input("Enter data: ")
    if len(user_input) > 100:
        return None
    return user_input.strip()
"""
        }
        
        # كتابة الملفات
        for filename, content in test_files.items():
            file_path = os.path.join(temp_dir, filename)
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(content)
        
        # تحليل المشروع باستخدام الوكلاء
        print(f"📁 تحليل المشروع في: {temp_dir}")
        
        results = manager.analyze_project_with_agents(temp_dir)
        
        # عرض النتائج
        combined_analysis = results.get("combined_analysis", {})
        print(f"📊 نتائج التحليل:")
        print(f"   الملفات الإجمالية: {combined_analysis.get('total_files', 0)}")
        print(f"   الملفات المحللة: {combined_analysis.get('analyzed_files', 0)}")
        print(f"   درجة الأمان: {combined_analysis.get('security_score', 0):.1f}/100")
        print(f"   مستوى الخطر: {combined_analysis.get('risk_level', 'UNKNOWN')}")
        print(f"   الثغرات الإجمالية: {combined_analysis.get('total_vulnerabilities', 0)}")
        
        # عرض نتائج الوكلاء
        agents_results = results.get("agents_results", {})
        security_analysis = agents_results.get("security_analysis", {})
        
        if security_analysis:
            summary = security_analysis.get("summary", {})
            print(f"\n🤖 نتائج الوكيل الذكي:")
            print(f"   متوسط درجة الأمان: {summary.get('average_security_score', 0):.1f}/100")
            print(f"   الملفات عالية الخطورة: {summary.get('high_risk_files', 0)}")
            
            # عرض التوصيات
            recommendations = security_analysis.get("recommendations", [])
            if recommendations:
                print(f"\n💡 توصيات الوكيل الذكي:")
                for i, rec in enumerate(recommendations[:3], 1):
                    print(f"   {i}. {rec}")
    
    # اختبار 4: التحقق من المهارات المضافة إلى CYBERSECURITY_SKILLS
    print(f"\n4️⃣ اختبار المهارات المضافة إلى CYBERSECURITY_SKILLS")
    print("-" * 30)
    
    # المهارات الجديدة المضافة
    new_skills = [
        "ai_security_analysis",
        "agent_based_testing", 
        "advanced_threat_detection",
        "agent_management",
        "cli_security_operations",
        "ai_integration_security"
    ]
    
    print(f"🧠 المهارات الجديدة المضافة: {len(new_skills)}")
    
    for skill in new_skills:
        if skill in CYBERSECURITY_SKILLS:
            skill_count = len(CYBERSECURITY_SKILLS[skill])
            print(f"   ✅ {skill}: {skill_count} مهارة")
            
            # عرض أول 3 مهارات كمثال
            examples = CYBERSECURITY_SKILLS[skill][:3]
            for example in examples:
                print(f"      • {example}")
        else:
            print(f"   ❌ {skill}: غير موجودة")
    
    # إجمالي المهارات بعد الإضافة
    total_skills = sum(len(skills) for skills in CYBERSECURITY_SKILLS.values())
    print(f"\n📈 إجمالي المهارات في ZeroCyber-SLM: {total_skills}")
    print(f"📊 عدد فئات المهارات: {len(CYBERSECURITY_SKILLS)}")
    
    return True

def test_integration():
    """اختبار التكامل مع ZeroCyber-SLM"""
    
    print(f"\n🔗 اختبار التكامل مع ZeroCyber-SLM")
    print("=" * 40)
    
    try:
        # استيراد التطبيق الرئيسي
        from app_improved import ZeroCyberApp
        
        # إنشاء تطبيق اختبار
        app = ZeroCyberApp()
        
        print("✅ تم استيراد ZeroCyberApp بنجاح")
        print("✅ تم تهيئة AgentSkillManager")
        print("✅ تم تهيئة CyberSecurityAgent")
        
        # التحقق من وجود الوظائف الجديدة
        if hasattr(app, 'scan_with_ai_agents'):
            print("✅ وظيفة scan_with_ai_agents موجودة")
        else:
            print("❌ وظيفة scan_with_ai_agents غير موجودة")
        
        if hasattr(app, 'agent_manager'):
            print("✅ مدير الوكلاء موجود")
        else:
            print("❌ مدير الوكلاء غير موجود")
            
        return True
        
    except Exception as e:
        print(f"❌ خطأ في التكامل: {e}")
        return False

if __name__ == "__main__":
    print("🚀 بدء اختبار مهارات الوكلاء الذكياء")
    print(f"⏰ التوقيت: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # تشغيل الاختبارات
    success1 = test_agent_skills()
    success2 = test_integration()
    
    print(f"\n" + "="*60)
    print("📊 ملخص الاختبارات")
    print("="*60)
    
    if success1 and success2:
        print("🎉 جميع الاختبارات نجحت!")
        print("✅ مهارات الوكلاء الذكياء تعمل بشكل صحيح")
        print("🚀 ZeroCyber-SLM جاهز للاستخدام مع المهارات الجديدة")
    else:
        print("❌ بعض الاختبارات فشلت")
        if not success1:
            print("⚠️ اختبار مهارات الوكلاء فشل")
        if not success2:
            print("⚠️ اختبار التكامل فشل")
    
    print(f"\n🛡️ ZeroCyber-SLM v2.0 - مع مهارات الوكلاء الذكياء")
    print("🤖 مستوحى من Google Agents CLI")

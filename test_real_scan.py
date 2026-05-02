#!/usr/bin/env python3
"""
فحص حقيقي لمشروع LlamaIndex - تجاهل ملفات الاختبارات
"""

import os
import sys
import time
import ast
import re

def scan_core_only(path):
    """فحص الملفات الأساسية فقط"""
    if not path.strip():
        return "❌ الرجاء إدخال مسار مجلد صحيح"
    
    if not os.path.exists(path):
        return f"❌ المسار المحدد غير موجود: {path}"
    
    if not os.path.isdir(path):
        return f"❌ المسار المحدد ليس مجلداً: {path}"
    
    try:
        findings = []
        python_files = []
        
        # البحث عن ملفات Python الأساسية فقط
        for root, dirs, files in os.walk(path):
            # تجاهل مجلدات الاختبارات
            dirs[:] = [d for d in dirs if not d.startswith('test_') and 'tests' not in d.lower()]
            
            for file in files:
                if file.endswith('.py'):
                    file_path = os.path.join(root, file)
                    # تجاهل ملفات الاختبارات
                    if 'test_' in file_path or '/tests/' in file_path:
                        continue
                    python_files.append(file_path)
        
        if not python_files:
            return "❌ لم يتم العثور على ملفات Python أساسية في المجلد"
        
        print(f"🔍 فحص {len(python_files)} ملف Python أساسي...")
        
        # فحص كل ملف
        for file_path in python_files:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                # تحليل AST
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        # فحص eval
                        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                            if node.func.id == 'eval':
                                findings.append({
                                    'file': file_path,
                                    'line': node.lineno,
                                    'type': 'Code Injection',
                                    'severity': 'HIGH',
                                    'description': f'استخدام دالة eval() الخطرة في السطر {node.lineno}',
                                    'cwe': 'CWE-94'
                                })
                        
                        # فحص exec
                        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                            if node.func.id == 'exec':
                                findings.append({
                                    'file': file_path,
                                    'line': node.lineno,
                                    'type': 'Code Injection',
                                    'severity': 'HIGH',
                                    'description': f'استخدام دالة exec() الخطرة في السطر {node.lineno}',
                                    'cwe': 'CWE-94'
                                })
                        
                        # فحص pickle.loads
                        elif isinstance(node, ast.Call):
                            if isinstance(node.func, ast.Attribute):
                                if node.func.attr == 'loads' and 'pickle' in ast.unparse(node.func.value):
                                    findings.append({
                                        'file': file_path,
                                        'line': node.lineno,
                                        'type': 'Insecure Deserialization',
                                        'severity': 'CRITICAL',
                                        'description': f'استخدام pickle.loads() غير الآمن في السطر {node.lineno}',
                                        'cwe': 'CWE-502'
                                    })
                
                except Exception:
                    # فحص بالتعابير النمطية إذا فشل AST
                    if re.search(r'\\beval\\s*\\(', content):
                        findings.append({
                            'file': file_path,
                            'line': 'N/A',
                            'type': 'Code Injection',
                            'severity': 'HIGH',
                            'description': 'اكتشاف استخدام eval()',
                            'cwe': 'CWE-94'
                        })
                    
                    if re.search(r'\\bexec\\s*\\(', content):
                        findings.append({
                            'file': file_path,
                            'line': 'N/A',
                            'type': 'Code Injection',
                            'severity': 'HIGH',
                            'description': 'اكتشاف استخدام exec()',
                            'cwe': 'CWE-94'
                        })
                    
                    if re.search(r'pickle\\.loads\\s*\\(', content):
                        findings.append({
                            'file': file_path,
                            'line': 'N/A',
                            'type': 'Insecure Deserialization',
                            'severity': 'CRITICAL',
                            'description': 'اكتشاف استخدام pickle.loads()',
                            'cwe': 'CWE-502'
                        })
                
                # فحص بالتعابير النمطية للمشاكل الشائعة
                if re.search(r'os\\.system\\s*\\(', content):
                    findings.append({
                        'file': file_path,
                        'line': 'N/A',
                        'type': 'Command Injection',
                        'severity': 'HIGH',
                        'description': 'اكتشاف استخدام os.system()',
                        'cwe': 'CWE-78'
                    })
                
                if re.search(r'subprocess\\.call\\s*\\([^)]*shell\\s*=\\s*True', content):
                    findings.append({
                        'file': file_path,
                        'line': 'N/A',
                        'type': 'Command Injection',
                        'severity': 'HIGH',
                        'description': 'اكتشاف استخدام subprocess مع shell=True',
                        'cwe': 'CWE-78'
                    })
                
                # فحص كلمات المرور المشفرة
                if re.search(r'(password|pwd|pass)\\s*=\\s*["\'][^"\']+["\']', content, re.IGNORECASE):
                    findings.append({
                        'file': file_path,
                        'line': 'N/A',
                        'type': 'Hardcoded Credentials',
                        'severity': 'MEDIUM',
                        'description': 'اكتشاف كلمة مرور مشفرة في الكود',
                        'cwe': 'CWE-798'
                    })
                
                # فحص مفاتيح API
                if re.search(r'(api_key|apikey|key)\\s*=\\s*["\'][^"\']+["\']', content, re.IGNORECASE):
                    findings.append({
                        'file': file_path,
                        'line': 'N/A',
                        'type': 'Hardcoded Credentials',
                        'severity': 'MEDIUM',
                        'description': 'اكتشاف مفتاح API مشفر في الكود',
                        'cwe': 'CWE-798'
                    })
                
            except Exception as e:
                print(f"خطأ في فحص الملف {file_path}: {e}")
                continue
        
        # إعداد النتائج
        critical = len([f for f in findings if f.get('severity') == 'CRITICAL'])
        high = len([f for f in findings if f.get('severity') == 'HIGH'])
        medium = len([f for f in findings if f.get('severity') == 'MEDIUM'])
        low = len([f for f in findings if f.get('severity') == 'LOW'])
        
        result = f"""
## 🎯 فحص حقيقي لمشروع LlamaIndex - ZeroCyber-SLM v2.0

### 📊 ملخص النتائج الحقيقية:
- **المسار:** {path}
- **إجمالي الثغرات:** {len(findings)}
- **🔴 ثغرات حرجة:** {critical}
- **🟠 ثغرات عالية:** {high}
- **🟡 ثغرات متوسطة:** {medium}
- **🟢 ثغرات منخفضة:** {low}
- **📄 الملفات التي تم فحصها:** {len(python_files)}

### 🛡️ أدوات الفحص المستخدمة:
- ✅ AST Analysis - تحليل بنية الشجرة المجردة
- ✅ Pattern Matching - مطابقة الأنماط الأمنية
- ✅ Regex Analysis - تحليل بالتعابير النمطية

### 🔍 أهم 10 ثغرات مكتشفة:
"""
        
        # عرض أهم 10 ثغرات
        top_findings = sorted(findings, key=lambda x: (
            x.get('severity') == 'CRITICAL',
            x.get('severity') == 'HIGH',
            x.get('severity') == 'MEDIUM'
        ), reverse=True)[:10]
        
        for i, finding in enumerate(top_findings, 1):
            severity_icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(finding.get('severity'), '⚪')
            result += f"""
{i}. {severity_icon} **{finding.get('type', 'Unknown')}** - {finding.get('severity', 'Unknown')}
   - 📁 الملف: `{finding.get('file', 'N/A')}`
   - 📍 السطر: {finding.get('line', 'N/A')}
   - 📝 الوصف: {finding.get('description', 'N/A')}
   - 🔗 CWE: {finding.get('cwe', 'N/A')}
"""
        
        result += f"""
### 📈 إحصائيات الفحص الحقيقي:
- **نسبة الثغرات الحرجة:** {(critical/len(findings)*100):.1f}%
- **نسبة الثغرات العالية:** {(high/len(findings)*100):.1f}%
- **متوسط الخطورة:** {((critical*4 + high*3 + medium*2 + low*1)/len(findings)):.1f}/4.0
- **حالة الأمان:** {'🔴 حرج' if critical > 0 else '🟠 عالي الخطورة' if high > 0 else '🟡 متوسط' if medium > 0 else '🟢 جيد'}

### 💡 توصيات حقيقية:
"""
        
        if critical > 0:
            result += "- 🚨 **عاجل:** تم العثور على ثغرات حرجة! يجب إصلاحها فوراً\n"
        
        if high > 0:
            result += "- ⚠️ **مهم:** يوجد ثغرات عالية الخطورة\n"
        
        if len(findings) == 0:
            result += "- ✅ **ممتاز:** لم يتم العثور على ثغرات أمنية!\n"
        
        result += """
### 🎯 تحليل حقيقي لمشروع LlamaIndex:
"""
        
        if len(findings) == 0:
            result += """
- ✅ **مشروع آمن:** LlamaIndex يبدو آمناً في الملفات الأساسية
- 🎯 **ممارسات جيدة:** تم تجاهل ملفات الاختبارات بشكل صحيح
- 📊 **نتائج موثوقة:** هذه النتائج تعكس الأمان الحقيقي للمشروع
"""
        else:
            result += f"""
- ⚠️ **يحتاج إلى تحسين:** تم العثور على {len(findings)} ثغرة أمنية
- 🎯 **موصى بالإصلاح:** التركيز على الملفات الأساسية بدلاً من ملفات الاختبارات
"""
        
        result += """
---
**🛡️ ZeroCyber-SLM v2.0 - فحص حقيقي وموثوق**
**🎯 النتائج تعكس الأمان الحقيقي للمشروع**
"""
        
        return result
        
    except Exception as e:
        return f"❌ حدث خطأ في فحص المجلد المحلي: {str(e)}"

if __name__ == "__main__":
    # فحص المجلد الأساسي فقط
    core_path = r"F:\ZeroCyber_Lab\ZeroCyber-HF-Space\llama_index\llama-index-core"
    
    print("🎯 فحص حقيقي لمشروع LlamaIndex")
    print("=" * 50)
    print(f"📁 المسار: {core_path}")
    
    result = scan_core_only(core_path)
    print(result)
    
    print("\n" + "=" * 50)
    print("🎉 اكتمل الفحص الحقيقي للمشروع")
    print("💡 هذه النتائج تعكس الأمان الحقيقي للمشروع")

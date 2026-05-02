#!/usr/bin/env python3
"""
وحدة مهارات الوكلاء الذكياء - مستوحاة من Google Agents CLI
مضافة إلى ZeroCyber-SLM لتوسيع قدرات الأمان السيبراني
"""

import json
import subprocess
import tempfile
import os
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path
from dataclasses import dataclass

logger = logging.getLogger("ZeroCyber.AgentSkills")


@dataclass
class AgentConfig:
    """إعدادات الوكيل الذكي"""
    model_name: str = "gpt-3.5-turbo"
    temperature: float = 0.1
    max_tokens: int = 2000
    timeout: int = 60
    enable_security_analysis: bool = True
    enable_code_review: bool = True
    enable_threat_modeling: bool = True


class CyberSecurityAgent:
    """وكيل الأمان السيبراني الذكي"""
    
    def __init__(self, config: AgentConfig = None):
        self.config = config or AgentConfig()
        self.security_patterns = self._load_security_patterns()
        self.threat_models = self._load_threat_models()
        
    def _load_security_patterns(self) -> Dict[str, List[str]]:
        """تحميل أنماط الأمان المعروفة"""
        return {
            "authentication": [
                "password hashing", "multi-factor auth", "OAuth 2.0", "JWT tokens",
                "session management", "biometric auth", "certificate-based auth"
            ],
            "authorization": [
                "role-based access control", "attribute-based access control", 
                "least privilege principle", "permission management", "access policies"
            ],
            "input_validation": [
                "SQL injection prevention", "XSS protection", "CSRF tokens",
                "input sanitization", "parameterized queries", "output encoding"
            ],
            "cryptography": [
                "AES encryption", "RSA encryption", "hashing algorithms", 
                "digital signatures", "key management", "secure random generation"
            ],
            "network_security": [
                "HTTPS/TLS", "firewall rules", "intrusion detection", 
                "network segmentation", "VPN", "secure protocols"
            ],
            "data_protection": [
                "data encryption at rest", "data encryption in transit", 
                "data masking", "privacy by design", "GDPR compliance", "data minimization"
            ]
        }
    
    def _load_threat_models(self) -> Dict[str, List[str]]:
        """تحميل نماذج التهديدات"""
        return {
            "STRIDE": [
                "Spoofing", "Tampering", "Repudiation", "Information Disclosure", 
                "Denial of Service", "Elevation of Privilege"
            ],
            "OWASP_Top_10": [
                "Broken Access Control", "Cryptographic Failures", "Injection",
                "Insecure Design", "Security Misconfiguration", 
                "Vulnerable Components", "Authentication Failures",
                "Software/Data Integrity Failures", "Logging/Monitoring Failures",
                "Server-Side Request Forgery"
            ],
            "MITRE_ATT&CK": [
                "Initial Access", "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Exfiltration", "Impact", "Command and Control"
            ]
        }
    
    def analyze_code_security(self, code_content: str, file_path: str = "") -> Dict[str, Any]:
        """تحليل أمان الكود باستخدام الوكيل الذكي"""
        
        analysis = {
            "file_path": file_path,
            "security_score": 0,
            "vulnerabilities": [],
            "recommendations": [],
            "security_patterns_found": [],
            "threat_vectors": [],
            "compliance_issues": []
        }
        
        try:
            # تحليل الأنماط الأمنية
            for category, patterns in self.security_patterns.items():
                found_patterns = []
                for pattern in patterns:
                    if pattern.lower() in code_content.lower():
                        found_patterns.append(pattern)
                        analysis["security_score"] += 5
                
                if found_patterns:
                    analysis["security_patterns_found"].append({
                        "category": category,
                        "patterns": found_patterns
                    })
            
            # تحليل الثغرات الشائعة
            vulnerabilities = self._detect_vulnerabilities(code_content)
            analysis["vulnerabilities"] = vulnerabilities
            analysis["security_score"] -= len(vulnerabilities) * 10
            
            # تحليل نماذج التهديدات
            threat_vectors = self._analyze_threat_vectors(code_content)
            analysis["threat_vectors"] = threat_vectors
            
            # توليد التوصيات
            analysis["recommendations"] = self._generate_recommendations(
                vulnerabilities, analysis["security_patterns_found"]
            )
            
            # تحليل الامتثال
            analysis["compliance_issues"] = self._check_compliance(code_content)
            
            # حساب النتيجة النهائية
            analysis["security_score"] = max(0, min(100, analysis["security_score"]))
            
        except Exception as e:
            logger.error(f"خطأ في تحليل الأمان: {e}")
            analysis["error"] = str(e)
        
        return analysis
    
    def _detect_vulnerabilities(self, code_content: str) -> List[Dict[str, Any]]:
        """كشف الثغرات الأمنية في الكود"""
        
        vulnerabilities = []
        
        # قائمة الأنماط الخطرة
        dangerous_patterns = [
            {
                "pattern": r"eval\s*\(",
                "severity": "HIGH",
                "type": "Code Injection",
                "description": "استخدام دالة eval() الخطرة"
            },
            {
                "pattern": r"exec\s*\(",
                "severity": "HIGH", 
                "type": "Code Injection",
                "description": "استخدام دالة exec() الخطرة"
            },
            {
                "pattern": r"pickle\.load\s*\(",
                "severity": "HIGH",
                "type": "Insecure Deserialization",
                "description": "استخدام pickle.load() غير الآمن"
            },
            {
                "pattern": r"subprocess\.call\s*\([^,)]*shell\s*=\s*True",
                "severity": "HIGH",
                "type": "Command Injection",
                "description": "استخدام subprocess مع shell=True"
            },
            {
                "pattern": r"os\.system\s*\(",
                "severity": "HIGH",
                "type": "Command Injection", 
                "description": "استخدام os.system() الخطرة"
            },
            {
                "pattern": r"password\s*=\s*['\"][^'\"]*['\"]",
                "severity": "MEDIUM",
                "type": "Hardcoded Credentials",
                "description": "كلمة مرور مشفرة في الكود"
            },
            {
                "pattern": r"api_key\s*=\s*['\"][^'\"]*['\"]",
                "severity": "MEDIUM",
                "type": "Hardcoded Credentials",
                "description": "مفتاح API مشفر في الكود"
            },
            {
                "pattern": r"hashlib\.md5\s*\(",
                "severity": "MEDIUM",
                "type": "Weak Cryptography",
                "description": "استخدام خوارزمية MD5 الضعيفة"
            },
            {
                "pattern": r"random\.random\s*\(",
                "severity": "LOW",
                "type": "Weak Randomness",
                "description": "استخدام مولد أرقام عشوائي ضعيف"
            }
        ]
        
        import re
        
        for pattern_info in dangerous_patterns:
            matches = re.finditer(pattern_info["pattern"], code_content, re.IGNORECASE)
            
            for match in matches:
                line_number = code_content[:match.start()].count('\n') + 1
                line_content = code_content.split('\n')[line_number - 1].strip()
                
                vulnerabilities.append({
                    "type": pattern_info["type"],
                    "severity": pattern_info["severity"],
                    "line": line_number,
                    "code_snippet": line_content,
                    "description": pattern_info["description"],
                    "pattern": pattern_info["pattern"]
                })
        
        return vulnerabilities
    
    def _analyze_threat_vectors(self, code_content: str) -> List[Dict[str, Any]]:
        """تحليل نماذج التهديدات"""
        
        threat_vectors = []
        
        # تحليل بناءً على STRIDE
        stride_mapping = {
            "input validation": ["Spoofing", "Tampering"],
            "authentication": ["Spoofing", "Elevation of Privilege"],
            "authorization": ["Elevation of Privilege", "Repudiation"],
            "data storage": ["Information Disclosure", "Tampering"],
            "network communication": ["Information Disclosure", "Denial of Service"],
            "error handling": ["Denial of Service", "Information Disclosure"]
        }
        
        code_lower = code_content.lower()
        
        for category, threats in stride_mapping.items():
            if any(keyword in code_lower for keyword in category.split()):
                for threat in threats:
                    threat_vectors.append({
                        "model": "STRIDE",
                        "threat": threat,
                        "category": category,
                        "risk_level": self._calculate_risk_level(threat)
                    })
        
        return threat_vectors
    
    def _calculate_risk_level(self, threat: str) -> str:
        """حساب مستوى الخطر"""
        high_risk_threats = ["Elevation of Privilege", "Information Disclosure"]
        medium_risk_threats = ["Tampering", "Spoofing"]
        
        if threat in high_risk_threats:
            return "HIGH"
        elif threat in medium_risk_threats:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _generate_recommendations(self, vulnerabilities: List[Dict], patterns: List[Dict]) -> List[str]:
        """توليد توصيات أمنية"""
        
        recommendations = []
        
        # توصيات بناءً على الثغرات
        for vuln in vulnerabilities:
            if vuln["type"] == "Code Injection":
                recommendations.append(
                    "🔒 تجنب استخدام eval() و exec() - استخدم بدائل آمنة مثل ast.literal_eval()"
                )
            elif vuln["type"] == "Command Injection":
                recommendations.append(
                    "🛡️ استخدم subprocess مع shell=False أو استخدم subprocess.run مع قائمة منفصلة"
                )
            elif vuln["type"] == "Insecure Deserialization":
                recommendations.append(
                    "🔐 استخدم pickle.loads مع RestrictedUnpickler أو استخدم تنسيقات آمنة مثل JSON"
                )
            elif vuln["type"] == "Hardcoded Credentials":
                recommendations.append(
                    "🔑 استخدم متغيرات البيئة أو ملفات الإعدادات لتخزين البيانات الحساسة"
                )
            elif vuln["type"] == "Weak Cryptography":
                recommendations.append(
                    "🔒 استخدم خوارزميات تشفير قوية مثل SHA-256 بدلاً من MD5"
                )
        
        # توصيات بناءً على الأنماط الموجودة
        for pattern_group in patterns:
            category = pattern_group["category"]
            if len(pattern_group["patterns"]) < 3:  # إذا كان هناك قلة في الأنماط
                if category == "authentication":
                    recommendations.append(
                        "🔐 أضف طبقات مصادقة إضافية مثل MFA أو OAuth 2.0"
                    )
                elif category == "input_validation":
                    recommendations.append(
                        "🛡️ قم بتطبيق التحقق من صحة المدخلات على جميع نقاط الدخول"
                    )
                elif category == "cryptography":
                    recommendations.append(
                        "🔒 استخدم مكتبات تشفير حديثة وموثوقة"
                )
        
        return list(set(recommendations))  # إزالة التكرار
    
    def _check_compliance(self, code_content: str) -> List[Dict[str, str]]:
        """فحص الامتثال للمعايير"""
        
        compliance_issues = []
        
        # فحص الامتثال لـ OWASP
        owasp_checks = [
            {
                "standard": "OWASP A01 - Broken Access Control",
                "check": "access control",
                "recommendation": "قم بتطبيق ضوابط وصول صارمة"
            },
            {
                "standard": "OWASP A02 - Cryptographic Failures", 
                "check": "encryption",
                "recommendation": "استخدم تشفيراً قوياً للبيانات الحساسة"
            },
            {
                "standard": "OWASP A03 - Injection",
                "check": "parameterized queries",
                "recommendation": "استخدم استعلامات معلمات لمنع حقن SQL"
            }
        ]
        
        code_lower = code_content.lower()
        
        for check in owasp_checks:
            if check["check"] not in code_lower:
                compliance_issues.append({
                    "standard": check["standard"],
                    "issue": "لم يتم العثور على إجراءات الامتثال",
                    "recommendation": check["recommendation"]
                })
        
        return compliance_issues
    
    def generate_security_report(self, analysis_results: List[Dict]) -> Dict[str, Any]:
        """توليد تقرير أمني شامل"""
        
        report = {
            "summary": {
                "total_files_analyzed": len(analysis_results),
                "average_security_score": 0,
                "total_vulnerabilities": 0,
                "high_risk_files": 0
            },
            "vulnerability_summary": {},
            "security_patterns_summary": {},
            "threat_vectors_summary": {},
            "compliance_summary": {},
            "recommendations": [],
            "files_analysis": analysis_results
        }
        
        if not analysis_results:
            return report
        
        # حساب الإحصائيات
        total_score = 0
        total_vulns = 0
        high_risk_count = 0
        
        all_vulns = []
        all_patterns = []
        all_threats = []
        all_compliance = []
        all_recommendations = []
        
        for analysis in analysis_results:
            if "security_score" in analysis:
                total_score += analysis["security_score"]
            
            if "vulnerabilities" in analysis:
                total_vulns += len(analysis["vulnerabilities"])
                all_vulns.extend(analysis["vulnerabilities"])
                
                if len([v for v in analysis["vulnerabilities"] if v["severity"] == "HIGH"]) > 0:
                    high_risk_count += 1
            
            if "security_patterns_found" in analysis:
                all_patterns.extend(analysis["security_patterns_found"])
            
            if "threat_vectors" in analysis:
                all_threats.extend(analysis["threat_vectors"])
            
            if "compliance_issues" in analysis:
                all_compliance.extend(analysis["compliance_issues"])
            
            if "recommendations" in analysis:
                all_recommendations.extend(analysis["recommendations"])
        
        report["summary"]["average_security_score"] = total_score / len(analysis_results)
        report["summary"]["total_vulnerabilities"] = total_vulns
        report["summary"]["high_risk_files"] = high_risk_count
        
        # تلخيص الثغرات
        vuln_by_type = {}
        vuln_by_severity = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        for vuln in all_vulns:
            vuln_type = vuln["type"]
            vuln_severity = vuln["severity"]
            
            vuln_by_type[vuln_type] = vuln_by_type.get(vuln_type, 0) + 1
            vuln_by_severity[vuln_severity] += 1
        
        report["vulnerability_summary"] = {
            "by_type": vuln_by_type,
            "by_severity": vuln_by_severity
        }
        
        # تلخيص الأنماط الأمنية
        patterns_by_category = {}
        for pattern in all_patterns:
            category = pattern["category"]
            patterns_by_category[category] = patterns_by_category.get(category, 0) + len(pattern["patterns"])
        
        report["security_patterns_summary"] = patterns_by_category
        
        # تلخيص نماذج التهديدات
        threats_by_model = {}
        for threat in all_threats:
            model = threat["model"]
            threats_by_model[model] = threats_by_model.get(model, 0) + 1
        
        report["threat_vectors_summary"] = threats_by_model
        
        # تلخيص الامتثال
        compliance_by_standard = {}
        for issue in all_compliance:
            standard = issue["standard"]
            compliance_by_standard[standard] = compliance_by_standard.get(standard, 0) + 1
        
        report["compliance_summary"] = compliance_by_standard
        
        # التوصيات الرئيسية
        report["recommendations"] = list(set(all_recommendations))[:10]  # أهم 10 توصيات
        
        return report


class AgentSkillManager:
    """مدير مهارات الوكلاء"""
    
    def __init__(self):
        self.agents = {}
        self.skills_registry = self._initialize_skills_registry()
    
    def _initialize_skills_registry(self) -> Dict[str, Dict]:
        """تهيئة سجل المهارات"""
        return {
            "security_analysis": {
                "name": "تحليل الأمان السيبراني",
                "description": "تحليل شامل للأمان السيبراني باستخدام تقنيات الذكاء الاصطناعي",
                "capabilities": [
                    "كشف الثغرات الأمنية",
                    "تحليل نماذج التهديدات",
                    "فحص الامتثال للمعايير",
                    "توليد توصيات أمنية",
                    "تقييم درجة الأمان"
                ]
            },
            "code_review": {
                "name": "مراجعة الكود الأمنية",
                "description": "مراجعة تلقائية للكود من منظور الأمان",
                "capabilities": [
                    "تحليل جودة الكود",
                    "كشف الممارسات غير الآمنة",
                    "اقتراح تحسينات",
                    "فحص أفضل الممارسات"
                ]
            },
            "threat_modeling": {
                "name": "نمذجة التهديدات",
                "description": "تحليل التهديدات المحتملة ونقاط الضعف",
                "capabilities": [
                    "تحليل STRIDE",
                    "تقييم OWASP Top 10",
                    "تحليل MITRE ATT&CK",
                    "تحليل نقاط الهجوم"
                ]
            },
            "compliance_checking": {
                "name": "فحص الامتثال",
                "description": "فحص الامتثال للمعايير واللوائح الأمنية",
                "capabilities": [
                    "فحص OWASP",
                    "فحص معايير الصناعة",
                    "فحص متطلبات الامتثال",
                    "تقارير الامتثال"
                ]
            },
            "vulnerability_assessment": {
                "name": "تقييم الثغرات",
                "description": "تقييم شامل للثغرات الأمنية",
                "capabilities": [
                    "كشف الثغرات المعروفة",
                    "تحليل الخطورة",
                    "تقدير التأثير",
                    "أولويات الإصلاح"
                ]
            }
        }
    
    def get_agent(self, skill_type: str = "security_analysis") -> CyberSecurityAgent:
        """الحصول على وكيل ذكي لمهمة معينة"""
        
        if skill_type not in self.agents:
            self.agents[skill_type] = CyberSecurityAgent()
        
        return self.agents[skill_type]
    
    def analyze_project_with_agents(self, project_path: str) -> Dict[str, Any]:
        """تحليل المشروع باستخدام جميع الوكلاء"""
        
        results = {
            "project_path": project_path,
            "analysis_timestamp": datetime.now().isoformat(),
            "agents_results": {},
            "combined_analysis": {}
        }
        
        try:
            # الحصول على جميع ملفات Python
            python_files = []
            for root, dirs, files in os.walk(project_path):
                for file in files:
                    if file.endswith('.py'):
                        python_files.append(os.path.join(root, file))
            
            # تحليل كل ملف باستخدام الوكيل الرئيسي
            agent = self.get_agent("security_analysis")
            file_analyses = []
            
            for file_path in python_files[:50]:  # تحديد أول 50 ملف للسرعة
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    
                    analysis = agent.analyze_code_security(content, file_path)
                    file_analyses.append(analysis)
                    
                except Exception as e:
                    logger.error(f"خطأ في تحليل الملف {file_path}: {e}")
            
            # توليد تقرير شامل
            comprehensive_report = agent.generate_security_report(file_analyses)
            
            results["agents_results"]["security_analysis"] = comprehensive_report
            results["combined_analysis"] = {
                "total_files": len(python_files),
                "analyzed_files": len(file_analyses),
                "security_score": comprehensive_report["summary"]["average_security_score"],
                "total_vulnerabilities": comprehensive_report["summary"]["total_vulnerabilities"],
                "risk_level": self._calculate_project_risk_level(comprehensive_report)
            }
            
        except Exception as e:
            logger.error(f"خطأ في تحليل المشروع: {e}")
            results["error"] = str(e)
        
        return results
    
    def _calculate_project_risk_level(self, report: Dict[str, Any]) -> str:
        """حساب مستوى خطر المشروع"""
        
        summary = report.get("summary", {})
        score = summary.get("average_security_score", 0)
        high_risk_files = summary.get("high_risk_files", 0)
        total_vulns = summary.get("total_vulnerabilities", 0)
        
        if score >= 80 and high_risk_files == 0:
            return "LOW"
        elif score >= 60 and high_risk_files <= 1:
            return "MEDIUM"
        else:
            return "HIGH"
    
    def get_available_skills(self) -> Dict[str, Dict]:
        """الحصول على قائمة المهارات المتاحة"""
        return self.skills_registry
    
    def add_custom_skill(self, skill_id: str, skill_info: Dict[str, Any]):
        """إضافة مهارة مخصصة"""
        self.skills_registry[skill_id] = skill_info


# وظائف مساعدة للتكامل مع ZeroCyber-SLM
def integrate_agent_skills_with_zerocyber():
    """دمج مهارات الوكلاء مع ZeroCyber-SLM"""
    
    # تحديث إعدادات CYBERSECURITY_SKILLS في config.py
    agent_skills = {
        "ai_security_analysis": [
            "Automated vulnerability detection", "AI-powered code review",
            "Threat modeling automation", "Security pattern recognition",
            "Compliance checking automation", "Risk assessment AI",
            "Security scoring algorithms", "Vulnerability prioritization",
            "Security recommendation engine", "Threat intelligence analysis"
        ],
        "agent_based_testing": [
            "Autonomous security testing", "Agent-driven penetration testing",
            "Automated security workflows", "Intelligent security orchestration",
            "AI-assisted threat hunting", "Automated incident response",
            "Security agent coordination", "Distributed security analysis"
        ],
        "advanced_threat_detection": [
            "Machine learning threat detection", "Behavioral analysis",
            "Anomaly detection systems", "Predictive threat modeling",
            "Advanced persistent threat detection", "Zero-day vulnerability detection"
        ]
    }
    
    return agent_skills


if __name__ == "__main__":
    # اختبار الوحدة
    manager = AgentSkillManager()
    
    print("🤖 مهارات الوكلاء الذكياء في ZeroCyber-SLM")
    print("=" * 50)
    
    skills = manager.get_available_skills()
    for skill_id, skill_info in skills.items():
        print(f"\n📋 {skill_info['name']}")
        print(f"   📝 {skill_info['description']}")
        print(f"   🔧 القدرات: {len(skill_info['capabilities'])}")
        for capability in skill_info['capabilities'][:3]:
            print(f"      • {capability}")
    
    print(f"\n✅ تم تهيئة {len(skills)} مهارة وكيل ذكي")

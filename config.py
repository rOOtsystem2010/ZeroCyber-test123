#!/usr/bin/env python3
"""
إعدادات وتكوينات منصة ZeroCyber الأمنية
"""

from dataclasses import dataclass
from typing import Dict, List


@dataclass
class Config:
    """إعدادات أساسية لمنصة الأمان"""
    max_file_size: int = 2_000_000  # 2MB بدلاً من 500KB
    max_files: int = 1000  # زيادة من 200
    timeout: int = 600  # زيادة من 300 ثانية
    workers: int = 8  # زيادة من 4
    github_token: str = ""
    enable_bandit: bool = True
    enable_semgrep: bool = True
    enable_safety: bool = True
    enable_codeql: bool = False
    enable_clang: bool = False
    enable_ai_validation: bool = True
    output_format: str = "html"
    scan_dependencies: bool = True
    strict_mode: bool = True
    huntr_mode: bool = True
    huntr_require_external_impact: bool = True


# مؤشرات المهارات الأمنية
CYBERSECURITY_SKILLS = {
    "cloud_security": [
        "AWS IAM hardening", "GCP Security Command Center", "Azure Defender",
        "Kubernetes RBAC", "Docker security scanning", "Terraform security validation",
        "CloudTrail analysis", "GuardDuty", "Cloud Security Posture Management (CSPM)",
        "AWS Config rules", "Azure Policy", "GCP Forseti", "Kubernetes network policies",
        "Container security scanning (Trivy)", "Serverless security (AWS Lambda)"
    ],
    "threat_hunting": [
        "Sigma rules creation", "YARA rules", "ELK stack threat hunting",
        "Sysmon analysis", "Windows Event Log forensics", "Network traffic analysis (Zeek)",
        "MITRE ATT&CK mapping", "Atomic Red Team", "Velociraptor", "OSQuery",
        "KQL (Kusto Query Language)", "Splunk SPL", "Loki log aggregation",
        "MISP threat intelligence", "TheHive incident response"
    ],
    "malware_analysis": [
        "Ghidra reverse engineering", "IDA Pro scripting", "x64dbg debugging",
        "Unpacking UPX", "Memory forensics (Volatility)", "Sandbox evasion detection",
        "PE/ELF structure analysis", "YARA signature writing", "Cuckoo sandbox",
        "CAPA automation", "Radare2", "Binary ninja", "dnSpy .NET decompilation"
    ],
    "penetration_testing": [
        "Metasploit framework", "Burp Suite professional", "Nmap scripting engine",
        "SQLMap advanced usage", "BloodHound for Active Directory", "Kerberoasting",
        "LLMNR/NBT-NS poisoning", "Pass-the-hash", "Golden ticket attack",
        "Cobalt Strike", "Empire framework", "Responder", "Impacket toolkit",
        "Windows privilege escalation", "Linux privilege escalation"
    ],
    "incident_response": [
        "Containment strategies (network isolation)", "Eradication of persistence",
        "Forensic imaging (FTK, EnCase)", "Memory dump analysis", "Log correlation",
        "Root cause analysis", "Threat hunting automation", "SIEM rule creation",
        "Playbook development", "Crisis communication", "Post-incident reporting"
    ],
    "secure_coding": [
        "OWASP Top 10 mitigation", "Secure code review", "DevSecOps pipelines",
        "Static analysis (SAST)", "Dynamic analysis (DAST)", "Interactive testing (IAST)",
        "Dependency scanning (SCA)", "Container security", "Infrastructure as Code security",
        "API security testing", "Cryptography implementation", "Input validation"
    ],
    # 🤖 مهارات الوكلاء الذكياء الجديدة - مستوحاة من Google Agents CLI
    "ai_security_analysis": [
        "Automated vulnerability detection", "AI-powered code review",
        "Threat modeling automation", "Security pattern recognition",
        "Compliance checking automation", "Risk assessment AI",
        "Security scoring algorithms", "Vulnerability prioritization",
        "Security recommendation engine", "Threat intelligence analysis",
        "Machine learning security analysis", "Deep learning threat detection",
        "Neural network vulnerability scanning", "AI-based security orchestration"
    ],
    "agent_based_testing": [
        "Autonomous security testing", "Agent-driven penetration testing",
        "Automated security workflows", "Intelligent security orchestration",
        "AI-assisted threat hunting", "Automated incident response",
        "Security agent coordination", "Distributed security analysis",
        "Multi-agent security systems", "Autonomous vulnerability assessment",
        "AI-powered security testing", "Agent-based security validation"
    ],
    "advanced_threat_detection": [
        "Machine learning threat detection", "Behavioral analysis",
        "Anomaly detection systems", "Predictive threat modeling",
        "Advanced persistent threat detection", "Zero-day vulnerability detection",
        "AI-based malware analysis", "Intelligent threat intelligence",
        "Automated threat hunting", "Security behavior analytics",
        "Deep packet inspection AI", "Network anomaly detection"
    ],
    "agent_management": [
        "Security agent deployment", "Agent lifecycle management",
        "Multi-agent coordination", "Agent communication protocols",
        "Agent security hardening", "Autonomous agent operations",
        "Agent-based monitoring", "Intelligent agent orchestration",
        "Security agent scaling", "Agent performance optimization"
    ],
    "cli_security_operations": [
        "Command-line security tools", "Automated CLI security workflows",
        "Security scripting automation", "CLI-based vulnerability scanning",
        "Terminal security operations", "Command-line threat hunting",
        "Automated security CLI tools", "Security command orchestration",
        "CLI-based incident response", "Terminal security automation"
    ],
    "ai_integration_security": [
        "AI model security assessment", "ML pipeline security",
        "AI system vulnerability testing", "Machine learning security validation",
        "AI/ML security monitoring", "Intelligent system security",
        "AI-based security analytics", "ML model threat assessment",
        "Artificial intelligence security", "Deep learning security analysis"
    ]
}


# قواعد OWASP و CWE
OWASP_MAPPING = {
    "SQL Injection": ("A03:2021", "Injection", "CWE-89"),
    "XSS": ("A03:2021", "Injection", "CWE-79"),
    "Command Injection": ("A03:2021", "Injection", "CWE-78"),
    "Path Traversal": ("A01:2021", "Broken Access Control", "CWE-22"),
    "SSRF": ("A10:2021", "SSRF", "CWE-918"),
    "Code Injection": ("A03:2021", "Injection", "CWE-94"),
    "Insecure Deserialization": ("A08:2021", "Software and Data Integrity Failures", "CWE-502"),
    "Cryptographic Failures": ("A02:2021", "Cryptographic Failures", "CWE-327"),
    "Broken Authentication": ("A07:2021", "Identification and Authentication Failures", "CWE-287"),
    "Security Misconfiguration": ("A05:2021", "Security Misconfiguration", "CWE-16")
}


# مؤشرات MITRE ATT&CK
MITRE_MAPPING = {
    "SQL Injection": ("T1190", "Exploit Public-Facing App", "Initial Access", "CRITICAL"),
    "XSS": ("T1189", "Drive-by Compromise", "Initial Access", "HIGH"),
    "Command Injection": ("T1059", "Command Scripting Interpreter", "Execution", "CRITICAL"),
    "Path Traversal": ("T1005", "Data from Local System", "Collection", "HIGH"),
    "SSRF": ("T1046", "Network Service Discovery", "Discovery", "CRITICAL"),
    "Code Injection": ("T1059", "Command Scripting Interpreter", "Execution", "CRITICAL"),
    "Insecure Deserialization": ("T1055", "Process Injection", "Execution", "CRITICAL"),
    "Cryptographic Failures": ("T1600", "Weaken Encryption", "Defense Evasion", "HIGH"),
    "Broken Authentication": ("T1078", "Valid Accounts", "Defense Evasion", "HIGH"),
    "Security Misconfiguration": ("T1565", "Data Manipulation", "Impact", "MEDIUM")
}

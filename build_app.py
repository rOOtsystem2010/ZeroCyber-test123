"""
ZeroCyber-SLM v4.0 - Professional GitHub & Code Security Scanner
Generator script - builds app.py piece by piece
"""

sections = []

# ============================================================
# SECTION 1: IMPORTS + JINJA2 PATCH
# ============================================================
sections.append('''# ZeroCyber-SLM v4.0 - Professional GitHub & Code Security Scanner
# Competing with: Snyk, SonarCloud, Checkmarx, Semgrep
import jinja2.utils as _j2u
_orig_si = _j2u.LRUCache.__setitem__
_orig_gi = _j2u.LRUCache.__getitem__
def _ssi(self,k,v):
    try: _orig_si(self,k,v)
    except TypeError: pass
def _sgi(self,k):
    try: return _orig_gi(self,k)
    except TypeError: raise KeyError(k)
def _sg(self,k,d=None):
    try: return self[k]
    except (KeyError,TypeError): return d
_j2u.LRUCache.__setitem__=_ssi
_j2u.LRUCache.__getitem__=_sgi
_j2u.LRUCache.get=_sg
try:
    import gradio.networking as _gn
    _gn.url_ok=lambda u:True
except: pass

import gradio as gr
import re, hashlib, ast, json, os
import urllib.request, urllib.parse, urllib.error
from datetime import datetime
''')

# ============================================================
# SECTION 2: OWASP + CWE + SEVERITY MAPPING
# ============================================================
sections.append('''
# ===== OWASP Top 10 + CWE Mapping =====
OWASP = {
    "SQL Injection":           ("A03:2021","Injection","CWE-89"),
    "XSS":                     ("A03:2021","Injection","CWE-79"),
    "Command Injection":       ("A03:2021","Injection","CWE-78"),
    "Path Traversal":          ("A01:2021","Broken Access Control","CWE-22"),
    "SSRF":                    ("A10:2021","SSRF","CWE-918"),
    "Code Injection":          ("A03:2021","Injection","CWE-94"),
    "Log4Shell":               ("A06:2021","Vulnerable Components","CWE-917"),
    "XXE":                     ("A05:2021","Security Misconfiguration","CWE-611"),
    "Hardcoded Secret":        ("A07:2021","Auth Failures","CWE-798"),
    "Weak Cryptography":       ("A02:2021","Cryptographic Failures","CWE-327"),
    "Insecure Deserialization":("A08:2021","Integrity Failures","CWE-502"),
    "Open Redirect":           ("A01:2021","Broken Access Control","CWE-601"),
    "LDAP Injection":          ("A03:2021","Injection","CWE-90"),
    "Template Injection":      ("A03:2021","Injection","CWE-1336"),
    "Sensitive Data Exposure": ("A02:2021","Cryptographic Failures","CWE-200"),
    "Weak Password Policy":    ("A07:2021","Auth Failures","CWE-521"),
    "Dependency Vulnerability":("A06:2021","Vulnerable Components","CWE-1035"),
    "Debug Enabled":           ("A05:2021","Security Misconfiguration","CWE-215"),
    "Missing Auth":            ("A01:2021","Broken Access Control","CWE-306"),
    "IDOR":                    ("A01:2021","Broken Access Control","CWE-639"),
}

CVSS = {
    "CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 3.0, "INFO": 1.0
}
''')

# ============================================================
# SECTION 3: VULNERABILITY RULES (50+ rules, multi-language)
# ============================================================
sections.append('''
# ===== 50+ Vulnerability Rules (Multi-Language) =====
RULES = [
    # --- SQL Injection ---
    ("SQL Injection","CRITICAL", r\'(?i)(query|sql|stmt|cursor)\\s*[+]=?\\s*["\\\'].*(where|select|insert|update|delete)\',  "SQL string concatenation with variable"),
    ("SQL Injection","CRITICAL", r\'(?i)execute\\s*\\(\\s*["\\\'].*%[sd].*["\\\']\\s*%\',                                     "% formatting in SQL query"),
    ("SQL Injection","CRITICAL", r\'(?i)f["\\\'].*(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*\\{\',                               "f-string in SQL query"),
    ("SQL Injection","CRITICAL", r\'(?i)(?:SELECT|INSERT|UPDATE|DELETE).*\\+\\s*\\$?\',                                       "String concat in SQL"),
    ("SQL Injection","HIGH",     r\'(?i)mysqli?_query\\s*\\(\\s*\\$\\w+\\s*,\\s*["\\\'][^"\']*["\\\']\\s*\\.\\s*\\$\',        "PHP MySQL string concat"),

    # --- XSS ---
    ("XSS","HIGH",               r\'(?i)innerHTML\\s*[+]?=\\s*[^"\']*(?:req\\.|request\\.|param|input|user)\',               "innerHTML with user input"),
    ("XSS","HIGH",               r\'(?i)document\\.write\\s*\\(.*(?:location|param|query|input)\',                           "document.write with user input"),
    ("XSS","HIGH",               r\'(?i)echo\\s+\\$_(GET|POST|REQUEST|COOKIE)\',                                             "PHP echo unsanitized input"),
    ("XSS","MEDIUM",             r\'(?i)render_template_string\\s*\\(.*(?:request|param|input)\',                            "Flask render_template_string with user input"),
    ("XSS","MEDIUM",             r\'(?i)\\{\\{.*request\\.(?:args|form|values).*\\}\\}\',                                   "Jinja2 template with user input (no escape)"),

    # --- Command Injection ---
    ("Command Injection","CRITICAL", r\'(?i)os\\.system\\s*\\([^)]*(?:\\+|f["\\\']|format|%)\',                             "os.system with string concat"),
    ("Command Injection","CRITICAL", r\'(?i)subprocess\\.(?:call|run|Popen)\\s*\\(["\\\'].*\\$\',                           "subprocess with shell string"),
    ("Command Injection","CRITICAL", r\'(?i)exec\\s*\\(\\s*(?:request|\\$_(?:GET|POST|REQUEST|COOKIE))\',                   "exec() with user input"),
    ("Command Injection","CRITICAL", r\'(?i)shell_exec\\s*\\(\\s*\\$_(GET|POST|REQUEST)\',                                   "PHP shell_exec with user input"),
    ("Command Injection","HIGH",     r\'(?i)passthru\\s*\\(\\s*\\$_(GET|POST|REQUEST)\',                                     "PHP passthru with user input"),
    ("Command Injection","HIGH",     r\'(?i)popen\\s*\\([^)]*(?:\\+|format|f["\\\'])\',                                      "popen with string concat"),

    # --- Path Traversal ---
    ("Path Traversal","HIGH",    r\'(?i)open\\s*\\([^)]*(?:request|param|input|\\$_(GET|POST))[^)]*\\)\',                   "File open with user input"),
    ("Path Traversal","HIGH",    r\'(?i)(?:readfile|file_get_contents|include|require)\\s*\\(\\s*\\$_(GET|POST|REQUEST)\',   "PHP file inclusion with user input"),
    ("Path Traversal","HIGH",    r\'(?i)send_file\\s*\\([^)]*(?:request|param|args)\',                                       "Flask send_file with user input"),
    ("Path Traversal","MEDIUM",  r\'(?i)os\\.path\\.join\\s*\\([^)]*(?:request|param|input|args)\',                         "os.path.join with user input"),

    # --- SSRF ---
    ("SSRF","CRITICAL",          r\'(?i)requests?\\.(?:get|post|put|delete)\\s*\\([^)]*(?:request|param|input|url|host)\',  "HTTP request with user-controlled URL"),
    ("SSRF","CRITICAL",          r\'(?i)urllib.*urlopen\\s*\\([^)]*(?:request|param|input)\',                               "urllib with user input"),
    ("SSRF","HIGH",              r\'(?i)curl_exec\\s*\\(.*curl_setopt.*\\$_(GET|POST|REQUEST)\',                             "PHP cURL with user input"),
    ("SSRF","HIGH",              r\'(?i)file_get_contents\\s*\\(\\s*\\$_(GET|POST|REQUEST)\',                               "PHP file_get_contents with user URL"),

    # --- Insecure Deserialization ---
    ("Insecure Deserialization","CRITICAL", r\'(?i)pickle\\.(?:loads?|Unpickler)\\s*\\([^)]*(?:request|param|input|data)\', "pickle with user data"),
    ("Insecure Deserialization","CRITICAL", r\'(?i)yaml\\.load\\s*\\([^)]*(?:,\\s*Loader\\s*=\\s*yaml\\.(?:Full|Unsafe))?\', "yaml.load without SafeLoader"),
    ("Insecure Deserialization","HIGH",     r\'(?i)jsonpickle\\.decode\\s*\\(\',                                             "jsonpickle.decode (unsafe)"),
    ("Insecure Deserialization","HIGH",     r\'(?i)marshal\\.loads?\\s*\\([^)]*(?:request|param|input)\',                   "marshal with user data"),
    ("Insecure Deserialization","HIGH",     r\'(?i)unserialize\\s*\\(\\s*\\$_(GET|POST|REQUEST|COOKIE)\',                   "PHP unserialize with user data"),

    # --- Hardcoded Secrets ---
    ("Hardcoded Secret","CRITICAL", r\'(?i)(?:password|passwd|pwd)\\s*=\\s*["\\\'][^"\']{4,}["\\\'][^\\s]*$\',             "Hardcoded password"),
    ("Hardcoded Secret","CRITICAL", r\'(?i)(?:api_key|apikey|api_secret|access_key)\\s*=\\s*["\\\'][A-Za-z0-9/+=_-]{16,}\', "Hardcoded API key"),
    ("Hardcoded Secret","CRITICAL", r\'(?i)(?:secret_key|jwt_secret|auth_token)\\s*=\\s*["\\\'][^"\']{8,}["\\\'][\\s]*$\',  "Hardcoded secret key"),
    ("Hardcoded Secret","CRITICAL", r\'AKIA[0-9A-Z]{16}\',                                                                   "AWS Access Key ID"),
    ("Hardcoded Secret","CRITICAL", r\'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\',                                 "Embedded private key"),
    ("Hardcoded Secret","HIGH",     r\'(?i)(?:db_pass|database_password|mysql_password)\\s*=\\s*["\\\'][^"\']+["\\\']\\s*$\', "Hardcoded DB password"),

    # --- Weak Cryptography ---
    ("Weak Cryptography","HIGH",    r\'(?i)hashlib\\.(?:md5|sha1)\\s*\\(\',                                                 "Weak hash: MD5/SHA1"),
    ("Weak Cryptography","HIGH",    r\'(?i)DES\\s*\\.\\s*new\\s*\\(\',                                                      "Weak cipher: DES"),
    ("Weak Cryptography","MEDIUM",  r\'(?i)(?:ECB|MODE_ECB)\',                                                              "Weak cipher mode: ECB"),
    ("Weak Cryptography","MEDIUM",  r\'(?i)Random\\s*\\(\\s*\\)\\s*\\.\\s*(?:next|rand)\',                                  "Insecure random"),
    ("Weak Cryptography","HIGH",    r\'(?i)md5\\s*\\(\\s*\\$_(GET|POST|REQUEST|password)\',                                 "PHP md5 for password"),

    # --- Code Injection ---
    ("Code Injection","CRITICAL",   r\'(?i)eval\\s*\\([^)]*(?:request|param|input|\\$_(GET|POST)|args)\',                  "eval with user input"),
    ("Code Injection","CRITICAL",   r\'(?i)exec\\s*\\([^)]*(?:request|param|input|args)[^)]*\\)\',                         "exec with user input"),
    ("Code Injection","CRITICAL",   r\'(?i)__import__\\s*\\([^)]*(?:request|param|input)\',                                "__import__ with user input"),
    ("Code Injection","HIGH",       r\'(?i)compile\\s*\\([^)]*(?:request|param|input)\',                                   "compile with user input"),

    # --- Template Injection ---
    ("Template Injection","CRITICAL", r\'(?i)render_template_string\\s*\\([^)]*(?:request|param|input|\\$_)\',             "Server-Side Template Injection"),
    ("Template Injection","HIGH",     r\'(?i)Template\\s*\\([^)]*(?:request|param|input)\',                               "Jinja2 Template with user input"),
    ("Template Injection","HIGH",     r\'(?i)\\$\\{[^}]*(?:request|input|param)[^}]*\\}\',                                "Expression injection in template"),

    # --- Sensitive Data ---
    ("Sensitive Data Exposure","HIGH",  r\'(?i)(?:print|echo|var_dump|console\\.log)\\s*.*(?:password|token|secret|key)\', "Logging sensitive data"),
    ("Sensitive Data Exposure","MEDIUM",r\'(?i)//.*(?:TODO|FIXME|HACK).*(?:password|secret|auth|bypass)\',                 "Security TODO in comments"),
    ("Debug Enabled","MEDIUM",          r\'(?i)(?:DEBUG|debug)\\s*=\\s*(?:True|true|1|on)\',                               "Debug mode enabled"),
    ("Debug Enabled","MEDIUM",          r\'(?i)app\\.run\\s*\\([^)]*debug\\s*=\\s*True\',                                  "Flask debug mode on"),

    # --- Open Redirect ---
    ("Open Redirect","HIGH",        r\'(?i)(?:redirect|header.*Location)\\s*\\([^)]*(?:request|param|input|url|\\$_(GET|POST))\', "Open redirect with user URL"),

    # --- Missing Auth ---
    ("Missing Auth","HIGH",         r\'(?i)@app\\.route.*\\ndef\\s+\\w+.*:\\s*\\n(?:(?!login_required|require_auth|@requires).)*return\', "Route without auth check"),
]
''')

# ============================================================
# SECTION 4: PYTHON AST ANALYZER
# ============================================================
sections.append('''
# ===== Python AST Analyzer =====
class PythonASTScanner(ast.NodeVisitor):
    """Deep semantic analysis of Python code using AST"""
    def __init__(self):
        self.findings = []
        self.source_lines = []

    def scan(self, code, filename):
        self.findings = []
        self.source_lines = code.split("\\n")
        try:
            tree = ast.parse(code)
            self.visit(tree)
        except SyntaxError as e:
            pass
        return self.findings

    def _add(self, node, vuln_type, severity, desc):
        line = getattr(node, "lineno", 0)
        snippet = self.source_lines[line-1].strip() if 0 < line <= len(self.source_lines) else ""
        self.findings.append({
            "type": vuln_type, "severity": severity,
            "line": line, "snippet": snippet[:120],
            "description": desc, "source": "AST"
        })

    def visit_Call(self, node):
        func = ""
        if isinstance(node.func, ast.Attribute):
            func = node.func.attr
        elif isinstance(node.func, ast.Name):
            func = node.func.id

        # eval/exec with non-constant arg
        if func in ("eval","exec") and node.args:
            arg = node.args[0]
            if not isinstance(arg, ast.Constant):
                self._add(node,"Code Injection","CRITICAL","eval/exec with dynamic argument - RCE risk")

        # pickle.loads
        if func in ("loads","load") and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                self._add(node,"Insecure Deserialization","CRITICAL","pickle.load() - deserialization attack risk")

        # yaml.load without SafeLoader
        if func == "load" and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "yaml":
                is_safe = any(
                    (isinstance(kw.value, ast.Attribute) and "Safe" in getattr(kw.value,"attr",""))
                    or (isinstance(kw.value, ast.Name) and "Safe" in getattr(kw.value,"id",""))
                    for kw in node.keywords if kw.arg == "Loader"
                )
                if not is_safe:
                    self._add(node,"Insecure Deserialization","HIGH","yaml.load without SafeLoader")

        # hashlib.md5/sha1
        if func in ("md5","sha1") and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                self._add(node,"Weak Cryptography","HIGH",f"Weak hash algorithm: {func.upper()}")

        # os.system
        if func == "system" and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.args and not isinstance(node.args[0], ast.Constant):
                    self._add(node,"Command Injection","CRITICAL","os.system() with dynamic argument")

        # subprocess with shell=True
        if func in ("call","run","Popen") and isinstance(node.func, ast.Attribute):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                    self._add(node,"Command Injection","HIGH","subprocess with shell=True")

        # open() with user-controlled path (heuristic)
        if func == "open" and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                self._add(node,"Path Traversal","HIGH","open() with concatenated path")

        self.generic_visit(node)

    def visit_Assign(self, node):
        # Detect hardcoded secrets in assignments
        secret_keywords = ["password","passwd","secret","api_key","apikey","token","private_key","auth_key"]
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            if len(val) >= 6:  # non-trivial string
                for target in node.targets:
                    name = ""
                    if isinstance(target, ast.Name): name = target.id.lower()
                    elif isinstance(target, ast.Attribute): name = target.attr.lower()
                    if any(kw in name for kw in secret_keywords):
                        self._add(node,"Hardcoded Secret","CRITICAL",f"Hardcoded secret in variable: {name}")
        self.generic_visit(node)
''')

# ============================================================
# SECTION 5: MULTI-LANGUAGE REGEX SCANNER
# ============================================================
sections.append('''
# ===== Multi-Language File Scanner =====
LANG_MAP = {
    ".py":"python",".php":"php",".js":"javascript",".ts":"typescript",
    ".java":"java",".rb":"ruby",".go":"go",".cs":"csharp",
    ".jsp":"java",".asp":"asp",".aspx":"asp",".cfm":"coldfusion",
    ".env":"config",".yml":"config",".yaml":"config",".json":"config",
    ".xml":"config",".conf":"config",".cfg":"config",".ini":"config",
    ".sh":"shell",".bash":"shell",".zsh":"shell",
}

def get_language(filename):
    ext = os.path.splitext(filename.lower())[1]
    return LANG_MAP.get(ext, "unknown")

def scan_file_content(content, filename):
    """Scan file content for vulnerabilities"""
    findings = []
    language = get_language(filename)
    lines = content.split("\\n")

    # Python AST deep scan
    if language == "python":
        scanner = PythonASTScanner()
        ast_findings = scanner.scan(content, filename)
        findings.extend(ast_findings)

    # Regex rules for all languages
    for line_num, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") and language in ("python","shell"):
            continue

        for vuln_type, severity, pattern, desc in RULES:
            try:
                if re.search(pattern, line, re.IGNORECASE):
                    # Avoid duplicate from AST
                    already = any(
                        f["line"]==line_num and f["type"]==vuln_type
                        for f in findings if f.get("source")=="AST"
                    )
                    if not already:
                        findings.append({
                            "type": vuln_type,
                            "severity": severity,
                            "line": line_num,
                            "snippet": stripped[:120],
                            "description": desc,
                            "source": "RULE"
                        })
            except re.error:
                pass

    # Config/secrets scan
    if language == "config" or filename.endswith((".env",".cfg",".ini")):
        for line_num, line in enumerate(lines, 1):
            if re.search(r\'(?i)(password|secret|key|token|credential)\\s*[=:]\\s*\\S+\', line):
                if not re.search(r\'(?i)(example|placeholder|your_|<|>|\\$\\{|%%)\', line):
                    findings.append({
                        "type": "Hardcoded Secret", "severity": "CRITICAL",
                        "line": line_num, "snippet": line.strip()[:80]+"...",
                        "description": "Exposed secret in config file",
                        "source": "RULE"
                    })

    return findings

def compute_cvss(findings):
    if not findings: return 0.0
    scores = [CVSS.get(f["severity"],1.0) for f in findings]
    return round(min(10.0, max(scores) * 0.6 + sum(scores)/len(scores) * 0.4), 1)
''')

# ============================================================
# SECTION 6: GITHUB API SCANNER
# ============================================================
sections.append('''
# ===== GitHub Repository Scanner =====
SKIP_DIRS = {"node_modules",".git","vendor","dist","build",".cache","__pycache__",".next","venv",".venv"}
SCAN_EXTS = {".py",".php",".js",".ts",".java",".rb",".go",".cs",".jsp",".asp",".aspx",
             ".sh",".bash",".env",".yml",".yaml",".json",".xml",".conf",".cfg",".ini"}
MAX_FILE_SIZE = 200_000  # 200KB per file
MAX_FILES = 80

def parse_github_url(url):
    url = url.strip().rstrip("/")
    # Handle: https://github.com/owner/repo or github.com/owner/repo
    m = re.search(r\'github\\.com/([^/]+)/([^/\\s?#]+)\', url)
    if m:
        return m.group(1), m.group(2).replace(".git","")
    return None, None

def github_api_request(url, token=None):
    req = urllib.request.Request(url)
    req.add_header("User-Agent","ZeroCyber-Scanner/4.0")
    req.add_header("Accept","application/vnd.github.v3+json")
    if token and token.strip():
        req.add_header("Authorization",f"token {token.strip()}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise Exception("GitHub API rate limit exceeded. Add a token for 5000 req/hour.")
        elif e.code == 404:
            raise Exception("Repository not found or is private.")
        raise Exception(f"GitHub API error: {e.code}")
    except Exception as e:
        raise Exception(f"Network error: {str(e)[:100]}")

def get_repo_info(owner, repo, token=None):
    data = github_api_request(f"https://api.github.com/repos/{owner}/{repo}", token)
    return {
        "name": data.get("full_name",""),
        "description": data.get("description",""),
        "language": data.get("language",""),
        "stars": data.get("stargazers_count",0),
        "forks": data.get("forks_count",0),
        "size_kb": data.get("size",0),
        "default_branch": data.get("default_branch","main"),
        "url": data.get("html_url","")
    }

def get_repo_tree(owner, repo, branch="main", token=None):
    try:
        data = github_api_request(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1", token)
        files = []
        for item in data.get("tree",[]):
            if item.get("type") != "blob": continue
            path = item.get("path","")
            size = item.get("size",0)
            if size > MAX_FILE_SIZE: continue
            parts = path.split("/")
            if any(p in SKIP_DIRS for p in parts): continue
            ext = os.path.splitext(path)[1].lower()
            if ext not in SCAN_EXTS: continue
            files.append({"path": path, "size": size, "sha": item.get("sha","")})
        return files
    except Exception:
        # Try master branch
        data = github_api_request(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/master?recursive=1", token)
        files = []
        for item in data.get("tree",[]):
            if item.get("type") != "blob": continue
            path = item.get("path","")
            size = item.get("size",0)
            if size > MAX_FILE_SIZE: continue
            parts = path.split("/")
            if any(p in SKIP_DIRS for p in parts): continue
            ext = os.path.splitext(path)[1].lower()
            if ext not in SCAN_EXTS: continue
            files.append({"path": path, "size": size, "sha": item.get("sha","")})
        return files

def download_file_content(owner, repo, path, branch="main", token=None):
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
    req = urllib.request.Request(url)
    req.add_header("User-Agent","ZeroCyber-Scanner/4.0")
    if token and token.strip():
        req.add_header("Authorization",f"token {token.strip()}")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            content = resp.read()
            try:
                return content.decode("utf-8")
            except UnicodeDecodeError:
                return content.decode("latin-1")
    except Exception:
        return None
''')

# ============================================================
# SECTION 7: REPORT GENERATOR
# ============================================================
sections.append('''
# ===== Professional Report Generator =====
def generate_report(all_findings, repo_info, scan_stats):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    total = len(all_findings)
    crits  = sum(1 for f in all_findings if f["severity"]=="CRITICAL")
    highs  = sum(1 for f in all_findings if f["severity"]=="HIGH")
    meds   = sum(1 for f in all_findings if f["severity"]=="MEDIUM")
    lows   = sum(1 for f in all_findings if f["severity"]=="LOW")
    cvss   = compute_cvss(all_findings)

    if cvss >= 9.0: risk_label = "CRITICAL"
    elif cvss >= 7.0: risk_label = "HIGH"
    elif cvss >= 5.0: risk_label = "MEDIUM"
    elif cvss >= 3.0: risk_label = "LOW"
    else: risk_label = "INFORMATIONAL"

    # Executive Summary
    report = f"""# ZeroCyber-SLM Security Report
**Generated:** {ts}  |  **Engine:** ZeroCyber-SLM v4.0

---

## Executive Summary

| Metric | Value |
|--------|-------|
| Repository | `{repo_info.get("name","N/A")}` |
| Files Scanned | {scan_stats.get("files_scanned",0)} |
| Lines Analyzed | {scan_stats.get("lines_analyzed",0):,} |
| Total Vulnerabilities | **{total}** |
| CVSS Score | **{cvss}/10** |
| Risk Level | **{risk_label}** |
| Scan Duration | {scan_stats.get("duration","N/A")} |

## Vulnerability Summary

| Severity | Count | OWASP Category |
|----------|-------|----------------|
| CRITICAL | **{crits}** | Injection, Auth Failures |
| HIGH | **{highs}** | Cryptographic Failures, SSRF |
| MEDIUM | **{meds}** | Security Misconfiguration |
| LOW | **{lows}** | Informational |

"""

    if total == 0:
        report += "**No vulnerabilities detected.** The scanned code appears secure.\\n\\n"
        return report

    # Findings by file
    from collections import defaultdict
    by_file = defaultdict(list)
    for f in all_findings:
        by_file[f.get("file","unknown")].append(f)

    report += "---\\n\\n## Detailed Findings\\n\\n"

    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    for filepath, findings in sorted(by_file.items()):
        file_cvss = compute_cvss(findings)
        report += f"### `{filepath}` — CVSS: {file_cvss}\\n\\n"
        sorted_findings = sorted(findings, key=lambda x: sev_order.get(x["severity"],5))
        for i, f in enumerate(sorted_findings, 1):
            owasp_info = OWASP.get(f["type"],("","",""))
            report += f"""**[{i}] {f["severity"]} — {f["type"]}** `Line {f["line"]}`
- **Description:** {f["description"]}
- **Code:** `{f["snippet"]}`
- **OWASP:** {owasp_info[0]} — {owasp_info[1]}
- **CWE:** [{owasp_info[2]}](https://cwe.mitre.org/data/definitions/{owasp_info[2].replace("CWE-","")}.html)
- **Fix:** {get_fix(f["type"])}

"""

    # Stats
    report += f"""---

## Recommendations

1. **Immediate** — Fix all CRITICAL vulnerabilities before deployment
2. **Parameterized Queries** — Replace all string-concatenated SQL
3. **Input Validation** — Sanitize all user input before processing
4. **Secrets Management** — Move hardcoded secrets to environment variables
5. **Dependency Audit** — Run `pip audit` / `npm audit` regularly

---
*ZeroCyber-SLM v4.0 | https://github.com/rOOtsystem2010/ZeroCyber-SLM*
"""
    return report

def get_fix(vuln_type):
    fixes = {
        "SQL Injection":            "Use parameterized queries / prepared statements",
        "XSS":                      "Escape output with html.escape() / use CSP headers",
        "Command Injection":        "Use subprocess with list args, never shell=True with user input",
        "Path Traversal":           "Validate and sanitize file paths, use os.path.realpath()",
        "SSRF":                     "Whitelist allowed URLs/IPs, block internal ranges",
        "Code Injection":           "Never use eval/exec with user input",
        "Hardcoded Secret":         "Use environment variables: os.environ.get('SECRET_KEY')",
        "Weak Cryptography":        "Use SHA-256+, bcrypt for passwords, AES-GCM for encryption",
        "Insecure Deserialization": "Use json.loads() instead of pickle, use yaml.safe_load()",
        "Open Redirect":            "Validate redirect URLs against a whitelist",
        "Template Injection":       "Never pass user input to render_template_string()",
        "Debug Enabled":            "Set DEBUG=False in production",
        "Sensitive Data Exposure":  "Remove logging of passwords/tokens",
        "Missing Auth":             "Add @login_required decorator to all sensitive routes",
    }
    return fixes.get(vuln_type, "Review and apply security best practices")
''')

# ============================================================
# SECTION 8: GRADIO FUNCTIONS
# ============================================================
sections.append('''
# ===== Gradio Functions =====
def scan_github_repo(repo_url, github_token, max_files_str, progress=gr.Progress()):
    if not repo_url.strip():
        return "Please enter a GitHub repository URL.", "", ""

    try:
        max_files = min(int(max_files_str) if str(max_files_str).isdigit() else 50, MAX_FILES)
    except: max_files = 50

    progress(0.05, desc="Parsing repository URL...")
    owner, repo = parse_github_url(repo_url)
    if not owner:
        return "Invalid GitHub URL. Example: https://github.com/company/webapp", "", ""

    try:
        progress(0.10, desc="Fetching repository info...")
        repo_info = get_repo_info(owner, repo, github_token)

        progress(0.20, desc="Scanning file tree...")
        files = get_repo_tree(owner, repo, repo_info["default_branch"], github_token)
        files = files[:max_files]

        if not files:
            return f"No scannable files found in {owner}/{repo}", "", ""

        all_findings = []
        total_lines = 0
        start_time = datetime.now()
        branch = repo_info["default_branch"]

        for i, file_info in enumerate(files):
            pct = 0.25 + (i / len(files)) * 0.65
            progress(pct, desc=f"Scanning {file_info['path']}...")
            content = download_file_content(owner, repo, file_info["path"], branch, github_token)
            if not content: continue
            total_lines += len(content.split("\\n"))
            findings = scan_file_content(content, file_info["path"])
            for f in findings:
                f["file"] = file_info["path"]
            all_findings.extend(findings)

        duration = str(datetime.now() - start_time).split(".")[0]
        scan_stats = {
            "files_scanned": len(files),
            "lines_analyzed": total_lines,
            "duration": duration
        }

        progress(0.95, desc="Generating report...")
        report = generate_report(all_findings, repo_info, scan_stats)

        # Summary card
        cvss = compute_cvss(all_findings)
        crits = sum(1 for f in all_findings if f["severity"]=="CRITICAL")
        highs = sum(1 for f in all_findings if f["severity"]=="HIGH")

        summary = f"""## Scan Complete: `{owner}/{repo}`

| | |
|---|---|
| **CVSS Score** | {cvss}/10 |
| **Critical** | {crits} |
| **High** | {highs} |
| **Total Issues** | {len(all_findings)} |
| **Files Scanned** | {len(files)} |
| **Lines Analyzed** | {total_lines:,} |
"""

        # Top findings preview
        top = sorted(all_findings, key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x["severity"],4))[:5]
        top_md = "## Top Findings\\n\\n"
        for f in top:
            top_md += f"- **{f['severity']}** `{f['file']}:{f['line']}` — {f['type']}\\n"

        progress(1.0, desc="Done!")
        return summary, top_md, report

    except Exception as e:
        return f"Error: {str(e)}", "", ""

def scan_uploaded_file(file_obj):
    if file_obj is None:
        return "Please upload a file.", ""
    try:
        with open(file_obj.name, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        filename = os.path.basename(file_obj.name)
        findings = scan_file_content(content, filename)
        cvss = compute_cvss(findings)
        repo_info = {"name": filename}
        scan_stats = {
            "files_scanned": 1,
            "lines_analyzed": len(content.split("\\n")),
            "duration": "< 1s"
        }
        for f in findings: f["file"] = filename
        report = generate_report(findings, repo_info, scan_stats)
        summary = f"## `{filename}` — CVSS: {cvss}/10 | {len(findings)} issues found"
        return summary, report
    except Exception as e:
        return f"Error: {str(e)}", ""
''')

# ============================================================
# SECTION 9: GRADIO UI
# ============================================================
sections.append('''
# ===== Gradio UI =====
with gr.Blocks(title="ZeroCyber-SLM v4.0 — Security Scanner") as demo:

    gr.HTML("""
    <div style="text-align:center;padding:20px 0 10px">
        <h1 style="font-size:2rem;font-weight:900;color:#3b82f6;margin:0">
            ZeroCyber-SLM v4.0
        </h1>
        <p style="color:#64748b;margin-top:6px;font-size:1rem">
            Professional Security Scanner — GitHub Repos &amp; Code Files
        </p>
        <div style="margin-top:12px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap">
            <span style="background:#dc2626;color:white;padding:5px 14px;border-radius:20px;font-weight:700">
                50+ Vulnerability Rules
            </span>
            <span style="background:#7c3aed;color:white;padding:5px 14px;border-radius:20px;font-weight:700">
                OWASP Top 10
            </span>
            <span style="background:#059669;color:white;padding:5px 14px;border-radius:20px;font-weight:700">
                CVSS Scoring
            </span>
            <span style="background:#d97706;color:white;padding:5px 14px;border-radius:20px;font-weight:700">
                AST Analysis
            </span>
            <a href="https://github.com/rOOtsystem2010/ZeroCyber-SLM" target="_blank"
               style="background:#1e293b;color:#60a5fa;padding:5px 14px;border-radius:20px;text-decoration:none">
                GitHub
            </a>
        </div>
    </div>
    """)

    with gr.Tabs():

        # ===== TAB 1: GitHub Scanner =====
        with gr.Tab("GitHub Scanner"):
            gr.Markdown("""
### Scan Any Public GitHub Repository
Enter a GitHub URL to scan all source files for OWASP Top 10 vulnerabilities, hardcoded secrets, weak cryptography, and more.
            """)
            with gr.Row():
                with gr.Column(scale=3):
                    repo_url_in = gr.Textbox(
                        label="GitHub Repository URL",
                        placeholder="https://github.com/company/webapp",
                        lines=1
                    )
                with gr.Column(scale=1):
                    max_files_in = gr.Textbox(label="Max Files", value="50", lines=1)

            github_token_in = gr.Textbox(
                label="GitHub Token (optional — for private repos & higher rate limit)",
                placeholder="ghp_xxxxxxxxxxxx",
                type="password", lines=1
            )

            gr.Examples(
                examples=[
                    ["https://github.com/OWASP/WebGoat","",30],
                    ["https://github.com/juice-shop/juice-shop","",40],
                    ["https://github.com/dvwa/dvwa","",30],
                ],
                inputs=[repo_url_in, github_token_in, max_files_in],
                label="Try Known Vulnerable Apps"
            )

            scan_btn = gr.Button("Scan Repository", variant="primary", size="lg")

            with gr.Row():
                summary_out  = gr.Markdown(label="Summary")
                top_out      = gr.Markdown(label="Top Findings")

            report_out = gr.Markdown(label="Full Report")

            scan_btn.click(
                fn=scan_github_repo,
                inputs=[repo_url_in, github_token_in, max_files_in],
                outputs=[summary_out, top_out, report_out]
            )

        # ===== TAB 2: File Scanner =====
        with gr.Tab("File Scanner"):
            gr.Markdown("""
### Upload & Scan Any Source File
Supports: Python, PHP, JavaScript, TypeScript, Java, Ruby, Go, C#, Shell scripts, Config files (.env, .yml)
            """)
            file_in  = gr.File(label="Upload Source File", file_types=[".py",".php",".js",".ts",".java",".rb",".go",".cs",".sh",".env",".yml",".yaml",".json",".xml",".conf"])
            scan_file_btn = gr.Button("Scan File", variant="primary", size="lg")
            file_summary_out = gr.Markdown()
            file_report_out  = gr.Markdown()
            scan_file_btn.click(
                fn=scan_uploaded_file,
                inputs=[file_in],
                outputs=[file_summary_out, file_report_out]
            )

        # ===== TAB 3: About =====
        with gr.Tab("About"):
            gr.Markdown("""
## ZeroCyber-SLM v4.0 — Professional Security Scanner

### What We Detect

| Category | Examples |
|----------|---------|
| SQL Injection | String concat, f-strings, % formatting in queries |
| Command Injection | os.system, subprocess, shell_exec, passthru |
| XSS | innerHTML, document.write, echo $_GET |
| Path Traversal | open() with user input, file_get_contents |
| Hardcoded Secrets | AWS keys, passwords, API keys, private keys |
| Insecure Deserialization | pickle.load, yaml.load, unserialize |
| Weak Cryptography | MD5, SHA1, DES, ECB mode |
| SSRF | requests with user URLs, cURL, urllib |
| Template Injection | render_template_string, Jinja2 with user input |
| Debug Enabled | DEBUG=True, Flask debug mode |

### vs. Competitors

| Feature | ZeroCyber | Snyk Free | SonarCloud Free |
|---------|:---------:|:---------:|:---------------:|
| No Login Required | YES | NO | NO |
| GitHub Scan | YES | YES | YES |
| File Upload | YES | NO | NO |
| Python AST Analysis | YES | NO | NO |
| CVSS Scoring | YES | YES | YES |
| OWASP + CWE Mapping | YES | YES | YES |
| 100% Free | YES | Limited | Limited |

**GitHub:** https://github.com/rOOtsystem2010/ZeroCyber-SLM

*Built by Rootsystem2101 — Helmi S H ALAGHA*
            """)

    gr.HTML("""
    <div style="text-align:center;padding:12px;color:#64748b;font-size:.8rem;border-top:1px solid #e2e8f0;margin-top:16px">
        ZeroCyber-SLM v4.0 | Professional Security Scanner |
        <a href="https://github.com/rOOtsystem2010/ZeroCyber-SLM" style="color:#3b82f6">GitHub</a>
    </div>
    """)

# Bypass gradio localhost health check
try:
    import gradio.networking as _gn
    _gn.url_ok = lambda u: True
except: pass

demo.launch(server_name="0.0.0.0", server_port=7860, show_error=True)
''')

# Write the final app.py
content = "\n".join(sections)
with open("F:/ZeroCyber_Lab/ZeroCyber-HF-Space/app.py", "w", encoding="utf-8") as f:
    f.write(content)

import py_compile, os
try:
    py_compile.compile("F:/ZeroCyber_Lab/ZeroCyber-HF-Space/app.py", doraise=True)
    print("SYNTAX OK")
except py_compile.PyCompileError as e:
    print("SYNTAX ERROR:", e)

size = os.path.getsize("F:/ZeroCyber_Lab/ZeroCyber-HF-Space/app.py")
lines = content.count("\n")
print(f"Size: {size:,} bytes | Lines: {lines}")

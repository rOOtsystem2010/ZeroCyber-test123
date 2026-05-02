"""
Dependency Checker for ZeroCyber-SLM v6.0

Analyzes project dependencies against a local known-vulnerability database.
"""

import json
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from packaging import version as pkg_version


@dataclass
class Dependency:
    """Information about a project dependency"""
    name: str
    version: str
    source_file: str


@dataclass
class DependencyVulnerability:
    """Information about a vulnerability in a dependency"""
    cve_id: str
    package: str
    current_version: str
    fixed_version: Optional[str]
    severity: str
    description: str
    source_file: str
    affected_versions: str = ""


class DependencyChecker:
    """Checks project dependencies against known_vulnerabilities.json"""

    DEPENDENCY_FILES = {
        'requirements.txt': 'pip',
        'Pipfile': 'pipenv',
        'pyproject.toml': 'poetry',
        'setup.py': 'setuptools',
        'setup.cfg': 'setuptools',
        'package.json': 'npm',
        'yarn.lock': 'yarn',
        'poetry.lock': 'poetry',
        'go.mod': 'go',
        'Cargo.toml': 'cargo'
    }

    def __init__(self, project_path: str, vuln_db_path: Optional[str] = None):
        """
        Initialize DependencyChecker

        Args:
            project_path: Path to the project
            vuln_db_path: Path to known_vulnerabilities.json (auto-detected if None)
        """
        self.project_path = Path(project_path)
        self.dependencies: List[Dependency] = []
        self.vulnerabilities: List[DependencyVulnerability] = []
        self._vuln_db: Dict[str, Dict] = {}
        self._load_vuln_db(vuln_db_path)

    def _load_vuln_db(self, vuln_db_path: Optional[str] = None):
        """Load known_vulnerabilities.json database"""
        if vuln_db_path is None:
            vuln_db_path = Path(__file__).parent / 'knowledge_base' / 'known_vulnerabilities.json'
        else:
            vuln_db_path = Path(vuln_db_path)

        if vuln_db_path.exists():
            try:
                with open(vuln_db_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                self._vuln_db = data.get('vulnerabilities', {})
            except (json.JSONDecodeError, IOError) as exc:
                print(f"[WARN] Failed to load vulnerability DB: {exc}")
                self._vuln_db = {}
        else:
            print(f"[WARN] Vulnerability DB not found: {vuln_db_path}")
            self._vuln_db = {}

    def scan_dependencies(self) -> List[Dependency]:
        """Scan project for all dependencies from all supported manifest files"""
        self.dependencies = []

        for filename, manager in self.DEPENDENCY_FILES.items():
            filepath = self.project_path / filename
            if filepath.exists():
                deps = self._parse_dependency_file(filepath, manager)
                self.dependencies.extend(deps)

        # Recursively search for nested dependency files (e.g. in sub-packages)
        for nested in self.project_path.rglob('requirements.txt'):
            if nested.name == 'requirements.txt' and nested not in [d.source_file for d in self.dependencies]:
                deps = self._parse_requirements_txt(nested.read_text(encoding='utf-8', errors='ignore'), nested)
                self.dependencies.extend(deps)

        return self.dependencies

    def _parse_dependency_file(self, filepath: Path, manager: str) -> List[Dependency]:
        """Parse a dependency file based on its manager type"""
        deps = []
        try:
            content = filepath.read_text(encoding='utf-8', errors='ignore')
        except (IOError, UnicodeDecodeError):
            return deps

        if manager == 'pip':
            deps.extend(self._parse_requirements_txt(content, filepath))
        elif manager == 'pipenv':
            deps.extend(self._parse_pipfile(content, filepath))
        elif manager in ('poetry', 'setuptools'):
            deps.extend(self._parse_pyproject_toml(content, filepath))
        elif manager == 'npm':
            deps.extend(self._parse_package_json(content, filepath))
        elif manager == 'go':
            deps.extend(self._parse_go_mod(content, filepath))
        elif manager == 'cargo':
            deps.extend(self._parse_cargo_toml(content, filepath))

        return deps

    def _parse_requirements_txt(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse requirements.txt / constraints.txt"""
        deps = []
        for raw in content.splitlines():
            line = raw.strip()
            if not line or line.startswith('#') or line.startswith('-'):
                continue
            # Handle extras: package[extra]==1.0
            m = re.match(r'^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*([=<>!~]+)?\s*([\d.a-zA-Z+-]*)', line)
            if m:
                name, op, ver = m.groups()
                ver = ver or 'latest'
                deps.append(Dependency(name.lower(), ver, str(filepath)))
        return deps

    def _parse_pipfile(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse Pipfile (TOML-ish)"""
        deps = []
        in_packages = False
        for line in content.splitlines():
            line = line.strip()
            if line.startswith('[packages]') or line.startswith('[dev-packages]'):
                in_packages = True
                continue
            if line.startswith('[') and in_packages:
                in_packages = False
                continue
            if in_packages and '=' in line:
                parts = line.split('=', 1)
                name = parts[0].strip().strip('"\'').lower()
                ver = parts[1].strip().strip('"\'').strip('*').replace('==', '').replace('>=', '')
                ver = ver or 'latest'
                deps.append(Dependency(name, ver, str(filepath)))
        return deps

    def _parse_pyproject_toml(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse pyproject.toml / setup.cfg (best-effort line-based)"""
        deps = []
        in_deps = False
        for line in content.splitlines():
            line = line.strip()
            if 'dependencies' in line.lower() and '[' in line:
                in_deps = True
                continue
            if in_deps and line.startswith(']'):
                in_deps = False
                continue
            if in_deps and line.startswith('['):
                in_deps = False
                continue
            if in_deps and ('=' in line or '>=' in line or '==' in line or '>' in line or '<' in line or '"' in line or "'" in line):
                # Handle array format: "name>=version", "name==version", "name", etc.
                # Remove quotes first
                line = line.strip('"\'').strip(',').strip()
                
                # Try to split by ==, >=, <=, >, <
                for op in ['==', '>=', '<=', '>', '<']:
                    if op in line:
                        parts = line.split(op, 1)
                        name = parts[0].strip().strip('"\'').lower()
                        ver = parts[1].strip().strip('"\'').strip('*').strip(',')
                        ver = ver or 'latest'
                        deps.append(Dependency(name, ver, str(filepath)))
                        break
                else:
                    # No version specified, just a name
                    if line and not line.startswith('#'):
                        name = line.lower()
                        ver = 'latest'
                        deps.append(Dependency(name, ver, str(filepath)))
        return deps

    def _parse_package_json(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse package.json (best-effort line-based)"""
        deps = []
        in_deps = False
        for line in content.splitlines():
            line = line.strip()
            if '"dependencies"' in line or '"devDependencies"' in line:
                in_deps = True
                continue
            if in_deps and line.startswith('}'):
                in_deps = False
                continue
            if in_deps and ':' in line:
                parts = line.split(':', 1)
                name = parts[0].strip().strip('"\'').lower()
                ver = parts[1].strip().strip('"\'').strip('*').replace('^', '').replace('~', '')
                ver = ver or 'latest'
                deps.append(Dependency(name, ver, str(filepath)))
        return deps

    def _parse_go_mod(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse go.mod"""
        deps = []
        for line in content.splitlines():
            line = line.strip()
            m = re.match(r'^require\s+\(?\s*([^\s]+)\s+([^\s)]+)', line)
            if m:
                deps.append(Dependency(m.group(1).lower(), m.group(2), str(filepath)))
        return deps

    def _parse_cargo_toml(self, content: str, filepath: Path) -> List[Dependency]:
        """Parse Cargo.toml (best-effort line-based)"""
        deps = []
        in_deps = False
        for line in content.splitlines():
            line = line.strip()
            if line.startswith('[dependencies]'):
                in_deps = True
                continue
            if in_deps and line.startswith('['):
                in_deps = False
                continue
            if in_deps and '=' in line:
                parts = line.split('=', 1)
                name = parts[0].strip().strip('"\'').lower()
                ver = parts[1].strip().strip('"\'').strip('*')
                ver = ver or 'latest'
                deps.append(Dependency(name, ver, str(filepath)))
        return deps

    # ── Version comparison helpers ─────────────────────────────────────

    def _is_version_affected(self, current: str, affected_spec: str) -> bool:
        """
        Check if `current` version matches the affected version spec.
        Spec can be: '<2.32.0' or '<4.2.16,<5.0.9,<5.1.1'
        """
        if not current or current == 'latest':
            return True  # assume latest might be vulnerable until proven otherwise

        try:
            cur_v = pkg_version.parse(current)
        except Exception:
            return False

        # Split by comma for multiple constraints
        constraints = [c.strip() for c in affected_spec.split(',')]
        for constraint in constraints:
            if not self._eval_single_constraint(cur_v, constraint):
                return False  # any failing constraint means NOT affected
        return True

    def _eval_single_constraint(self, cur_v, constraint: str) -> bool:
        """Evaluate a single version constraint like '<2.32.0' or '>=3.0.0'"""
        constraint = constraint.strip()
        if not constraint:
            return True

        # Extract operator and version
        m = re.match(r'^(<=|>=|<|>|==|!=|~=)?\s*([\d.a-zA-Z+-]+)', constraint)
        if not m:
            return False

        op, ver_str = m.groups()
        op = op or '=='
        try:
            ref_v = pkg_version.parse(ver_str)
        except Exception:
            return False

        if op == '<':
            return cur_v < ref_v
        elif op == '<=':
            return cur_v <= ref_v
        elif op == '>':
            return cur_v > ref_v
        elif op == '>=':
            return cur_v >= ref_v
        elif op == '==':
            return cur_v == ref_v
        elif op == '!=':
            return cur_v != ref_v
        elif op == '~=':
            # Compatible release: same major+minor
            return (cur_v.major == ref_v.major and
                    cur_v.minor == ref_v.minor and
                    cur_v >= ref_v)
        return False

    # ── Vulnerability checking ─────────────────────────────────────────

    def check_vulnerabilities(self) -> List[DependencyVulnerability]:
        """Check all discovered dependencies against the local vulnerability DB"""
        self.vulnerabilities = []

        for dep in self.dependencies:
            dep_name_lower = dep.name.lower()
            vuln_info = self._vuln_db.get(dep_name_lower)
            if not vuln_info:
                continue

            affected = vuln_info.get('affected_versions', '')
            if self._is_version_affected(dep.version, affected):
                self.vulnerabilities.append(DependencyVulnerability(
                    cve_id=vuln_info.get('cve_id', 'N/A'),
                    package=dep.name,
                    current_version=dep.version,
                    fixed_version=vuln_info.get('safe_version'),
                    severity=vuln_info.get('severity', 'UNKNOWN'),
                    description=vuln_info.get('description', f"Known vulnerability in {dep.name}"),
                    source_file=dep.source_file,
                    affected_versions=affected
                ))

        return self.vulnerabilities

    def get_dependency_report(self) -> Dict:
        """Get comprehensive dependency report for the reporter"""
        return {
            'total_dependencies': len(self.dependencies),
            'vulnerable_dependencies': len(self.vulnerabilities),
            'dependencies': [
                {'name': d.name, 'version': d.version, 'source': d.source_file}
                for d in self.dependencies
            ],
            'vulnerabilities': [
                {
                    'cve_id': v.cve_id,
                    'package': v.package,
                    'current_version': v.current_version,
                    'fixed_version': v.fixed_version,
                    'severity': v.severity,
                    'description': v.description,
                    'source_file': v.source_file,
                    'affected_versions': v.affected_versions
                }
                for v in self.vulnerabilities
            ]
        }

    def is_version_compatible(self, package: str, current_version: str, cve_id: str) -> bool:
        """Check if a specific version is patched for a given CVE"""
        vuln_info = self._vuln_db.get(package.lower())
        if not vuln_info or vuln_info.get('cve_id') != cve_id:
            return True  # unknown = assume safe
        affected = vuln_info.get('affected_versions', '')
        return not self._is_version_affected(current_version, affected)

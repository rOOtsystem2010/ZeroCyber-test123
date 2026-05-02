"""
Knowledge Base Manager for ZeroCyber-SLM v4.0

Manages local JSON databases for:
- Withdrawn CVEs
- CVE version information
- Dangerous patterns
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass


@dataclass
class CVEInfo:
    """Information about a CVE"""
    cve_id: str
    affected_versions: List[str]
    fixed_versions: List[str]
    package: str
    severity: str
    reason: Optional[str] = None
    is_withdrawn: bool = False


class KnowledgeBase:
    """Manages knowledge base databases"""

    def __init__(self, base_path: str = None):
        """
        Initialize KnowledgeBase

        Args:
            base_path: Path to knowledge_base directory
        """
        if base_path is None:
            base_path = os.path.join(os.path.dirname(__file__), 'knowledge_base')

        self.base_path = Path(base_path)
        self.withdrawn_cves = self._load_json('withdrawn_cves.json')
        self.cve_versions = self._load_json('cve_versions.json')
        self.dangerous_patterns = self._load_json('dangerous_patterns.json')

    def _load_json(self, filename: str) -> Dict:
        """Load JSON file from knowledge base"""
        filepath = self.base_path / filename
        if not filepath.exists():
            return {}

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return {}

    def _save_json(self, filename: str, data: Dict) -> bool:
        """Save data to JSON file"""
        filepath = self.base_path / filename
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            return True
        except IOError:
            return False

    def is_cve_withdrawn(self, cve_id: str) -> bool:
        """Check if a CVE has been withdrawn"""
        return cve_id in self.withdrawn_cves

    def get_cve_withdrawal_reason(self, cve_id: str) -> Optional[str]:
        """Get reason for CVE withdrawal"""
        if cve_id in self.withdrawn_cves:
            return self.withdrawn_cves[cve_id].get('reason')
        return None

    def get_cve_info(self, cve_id: str) -> Optional[CVEInfo]:
        """Get comprehensive CVE information"""
        if cve_id not in self.cve_versions:
            return None

        data = self.cve_versions[cve_id]
        is_withdrawn = self.is_cve_withdrawn(cve_id)
        reason = self.get_cve_withdrawal_reason(cve_id) if is_withdrawn else None

        return CVEInfo(
            cve_id=cve_id,
            affected_versions=data.get('affected', []),
            fixed_versions=data.get('fixed', []),
            package=data.get('package', ''),
            severity=data.get('severity', 'UNKNOWN'),
            reason=reason,
            is_withdrawn=is_withdrawn
        )

    def is_version_vulnerable(self, package: str, version: str) -> Optional[CVEInfo]:
        """
        Check if a specific package version is vulnerable

        Args:
            package: Package name
            version: Package version

        Returns:
            CVEInfo if vulnerable, None otherwise
        """
        from packaging import version

        for cve_id, data in self.cve_versions.items():
            if data.get('package') != package:
                continue

            # Skip withdrawn CVEs
            if self.is_cve_withdrawn(cve_id):
                continue

            affected = data.get('affected', [])
            fixed = data.get('fixed', [])

            # Check if version is in affected range
            for range_str in affected:
                if self._version_in_range(version, range_str):
                    return self.get_cve_info(cve_id)

        return None

    def _version_in_range(self, version_str: str, range_str: str) -> bool:
        """
        Check if version falls within a version range

        Args:
            version_str: Version to check (e.g., "1.2.3")
            range_str: Range string (e.g., "<1.2.0", ">=2.0.0")

        Returns:
            True if version is in range
        """
        from packaging import version

        try:
            v = version.parse(version_str)

            if range_str.startswith('<'):
                threshold = version.parse(range_str[1:])
                return v < threshold
            elif range_str.startswith('<='):
                threshold = version.parse(range_str[2:])
                return v <= threshold
            elif range_str.startswith('>'):
                threshold = version.parse(range_str[1:])
                return v > threshold
            elif range_str.startswith('>='):
                threshold = version.parse(range_str[2:])
                return v >= threshold
            elif range_str.startswith('=='):
                threshold = version.parse(range_str[2:])
                return v == threshold
        except:
            return False

        return False

    def get_dangerous_patterns(self) -> Dict[str, Any]:
        """Get all dangerous patterns"""
        return self.dangerous_patterns.get('patterns', {})

    def get_pattern_info(self, pattern: str) -> Optional[Dict]:
        """Get information about a specific dangerous pattern"""
        patterns = self.dangerous_patterns.get('patterns', {})
        return patterns.get(pattern)

    def is_pattern_dangerous(self, pattern: str) -> bool:
        """Check if a pattern is dangerous"""
        return pattern in self.dangerous_patterns.get('patterns', {})

    def add_withdrawn_cve(self, cve_id: str, reason: str, repository: str = None, fixed_version: str = None):
        """Add a withdrawn CVE to the knowledge base"""
        self.withdrawn_cves[cve_id] = {
            'reason': reason,
            'repository': repository,
            'fixed_version': fixed_version
        }
        self._save_json('withdrawn_cves.json', self.withdrawn_cves)

    def update_from_remote(self, remote_url: str = None) -> bool:
        """
        Update knowledge base from remote source

        Args:
            remote_url: URL to fetch updates from

        Returns:
            True if successful
        """
        # Placeholder for remote update functionality
        # In a real implementation, this would fetch from a GitHub raw URL or API
        return False

    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about the knowledge base"""
        return {
            'withdrawn_cves_count': len(self.withdrawn_cves),
            'cve_versions_count': len(self.cve_versions),
            'dangerous_patterns_count': len(self.dangerous_patterns.get('patterns', {}))
        }

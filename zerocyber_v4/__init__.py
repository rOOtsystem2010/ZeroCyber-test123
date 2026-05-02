"""
ZeroCyber-SLM v4.0 - Advanced SAST Tool

Context-aware static application security testing with knowledge base integration.
"""

__version__ = "4.0.0"
__author__ = "rOOtsystem2010"

from .scanner import Scanner, Vulnerability, ScanResult
from .knowledge_base import KnowledgeBase, CVEInfo
from .context_analyzer import ContextAnalyzer, SourceInfo
from .dependency_checker import DependencyChecker, Dependency, DependencyVulnerability
from .data_flow import DataFlowAnalyzer, DataFlowPath, DataFlowStep
from .reporter import Reporter

__all__ = [
    'Scanner',
    'Vulnerability',
    'ScanResult',
    'KnowledgeBase',
    'CVEInfo',
    'ContextAnalyzer',
    'SourceInfo',
    'DependencyChecker',
    'Dependency',
    'DependencyVulnerability',
    'DataFlowAnalyzer',
    'DataFlowPath',
    'DataFlowStep',
    'Reporter'
]

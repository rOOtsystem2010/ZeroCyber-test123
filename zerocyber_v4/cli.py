#!/usr/bin/env python3
"""
CLI for ZeroCyber-SLM v6.1

Command-line interface with full coverage, advanced taint analysis, dynamic CVSS scoring, and API-specific rules.
"""

import argparse
import sys
import os
from pathlib import Path
from datetime import datetime

from scanner import Scanner
from dependency_checker import DependencyChecker
from reporter import Reporter


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="ZeroCyber-SLM v6.1 - Full Coverage SAST with Advanced Taint Analysis & Dynamic CVSS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a directory with full coverage (includes tests by default)
  python cli.py /path/to/project

  # Scan with verbose output
  python cli.py /path/to/project --verbose

  # Include test files explicitly for maximum coverage
  python cli.py /path/to/project --include-tests

  # Skip test files explicitly
  python cli.py /path/to/project --skip-tests

  # Check dependencies only
  python cli.py /path/to/project --dependencies-only

  # Generate JSON report
  python cli.py /path/to/project --format json --output report.json

  # Generate HTML report
  python cli.py /path/to/project --format html --output report.html

  # Debug taint analysis
  python cli.py /path/to/project --taint-debug
        """
    )

    parser.add_argument(
        'target',
        nargs='?',
        help='Path to file or directory to scan'
    )

    parser.add_argument(
        '-f', '--format',
        choices=['markdown', 'json', 'html', 'huntr'],
        default='markdown',
        help='Output format (default: markdown)'
    )

    parser.add_argument(
        '-o', '--output',
        help='Output file path'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    parser.add_argument(
        '--skip-tests',
        action='store_true',
        default=False,
        help='Skip test files (default: False for v6.1 full coverage)'
    )

    parser.add_argument(
        '--include-tests',
        action='store_false',
        dest='skip_tests',
        help='Include test files in scan for maximum coverage (includes tests/, examples/, docs/)'
    )

    parser.add_argument(
        '--dependencies-only',
        action='store_true',
        help='Only check dependencies, skip source code scan'
    )

    parser.add_argument(
        '--taint-debug',
        action='store_true',
        help='Enable taint analysis debug output'
    )

    parser.add_argument(
        '--vuln-db-path',
        help='Path to known_vulnerabilities.json (default: ./knowledge_base/known_vulnerabilities.json)'
    )

    args = parser.parse_args()

    # Validate target
    if not args.target:
        parser.print_help()
        print("\n❌ Error: target path is required")
        return 1

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"❌ Error: Target path does not exist: {args.target}")
        return 1

    if args.verbose:
        print(f"🔍 ZeroCyber-SLM v6.1 - Full Coverage Scan with Dynamic CVSS")
        print(f"📂 Target: {args.target}")
        print(f"🧪 Skip Tests: {args.skip_tests}")
        print(f"🔍 Taint Debug: {args.taint_debug}")

    # Check dependencies with v6.1 DependencyChecker
    vuln_db_path = args.vuln_db_path if args.vuln_db_path else None
    dep_checker = DependencyChecker(str(target_path), vuln_db_path)
    deps = dep_checker.scan_dependencies()
    dep_vulns = dep_checker.check_vulnerabilities()

    if args.verbose:
        print(f"📦 Found {len(deps)} dependencies")
        print(f"⚠️  Found {len(dep_vulns)} vulnerable dependencies")

    # Scan source code with v6.1 Scanner
    scan_result = None
    if not args.dependencies_only:
        scanner = Scanner(str(target_path), skip_tests=args.skip_tests)
        scan_result = scanner.scan_directory()

        if args.verbose:
            print(f"📁 Total Files: {scan_result.total_files}")
            print(f"📁 Files Scanned: {scan_result.files_scanned}")
            print(f"🚫 Files Skipped: {scan_result.files_skipped}")
            coverage_pct = (scan_result.files_scanned / scan_result.total_files * 100) if scan_result.total_files > 0 else 0
            print(f"📊 Coverage: {coverage_pct:.1f}%")
            print(f"🐛 Found {len(scan_result.vulnerabilities)} vulnerabilities")
            stats = scanner.get_statistics()
            print(f"📊 Severity breakdown: {stats['severity_breakdown']}")
            if stats['skip_reasons']:
                print(f"📋 Skip reasons: {stats['skip_reasons']}")

        if args.taint_debug and scan_result.vulnerabilities:
            print("\n🔍 Taint Analysis Debug:")
            for vuln in scan_result.vulnerabilities:
                print(f"  [{vuln.id}] {vuln.title}")
                if vuln.taint_path:
                    for step in vuln.taint_path:
                        print(f"    - {step}")

    # Generate report
    if args.dependencies_only:
        # Dependency-only report
        if args.format == 'json':
            import json
            report = json.dumps(dep_checker.get_dependency_report(), indent=2)
        else:
            report = f"""# Dependency Vulnerability Report - ZeroCyber-SLM v6.0
## Generated: {datetime.now().isoformat()}

Total Dependencies: {len(deps)}
Vulnerable Dependencies: {len(dep_vulns)}

"""
            for vuln in dep_vulns:
                report += f"""
### {vuln.cve_id} - {vuln.severity}
**Package:** {vuln.package}
**Current Version:** {vuln.current_version}
**Fixed Version:** {vuln.fixed_version or 'N/A'}
**Source File:** {vuln.source_file}
**Affected Versions:** {vuln.affected_versions}
**Description:** {vuln.description}

"""
    else:
        # Full report with v6.0 Reporter
        reporter = Reporter(scan_result, dep_vulns)

        if args.format == 'markdown':
            report = reporter.generate_markdown()
        elif args.format == 'json':
            report = reporter.generate_json()
        elif args.format == 'html':
            report = reporter.generate_html()
        elif args.format == 'huntr':
            # Generate huntr report for first vulnerability
            if scan_result.vulnerabilities:
                huntr_report = reporter.generate_huntr_report(scan_result.vulnerabilities[0])
                import json
                report = json.dumps(huntr_report, indent=2)
            else:
                report = "No vulnerabilities found to generate huntr report"
        else:
            report = reporter.generate_markdown()

    # Output report
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"✅ Report saved to: {args.output}")
        except IOError as e:
            print(f"❌ Error saving report: {e}")
            return 1
    else:
        print(report)

    # Summary
    print("\n" + "="*60)
    print("SCAN SUMMARY - ZeroCyber-SLM v6.1")
    print("="*60)
    if scan_result:
        print(f"Vulnerabilities Found: {len(scan_result.vulnerabilities)}")
        print(f"Total Files: {scan_result.total_files}")
        print(f"Files Scanned: {scan_result.files_scanned}")
        print(f"Files Skipped: {scan_result.files_skipped}")
        coverage_pct = (scan_result.files_scanned / scan_result.total_files * 100) if scan_result.total_files > 0 else 0
        print(f"Coverage: {coverage_pct:.1f}%")
        print(f"Scan Duration: {scan_result.scan_duration:.2f}s")
    print(f"Dependency Vulnerabilities: {len(dep_vulns)}")
    print("="*60)

    return 0


if __name__ == '__main__':
    sys.exit(main())

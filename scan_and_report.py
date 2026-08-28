"""
Website Security Scanner - Main CLI
---------------------------------------
Runs a full passive security scan against a target website and
produces a professional PDF report - ready to hand to a client.

Usage:
    python3 scan_and_report.py https://example.com
    python3 scan_and_report.py https://example.com --output my_report.pdf --client "Acme Corp"
"""

import argparse
import sys
import os

from scanner import run_scan
from report_generator import generate_pdf_report


def main():
    parser = argparse.ArgumentParser(description="Website Security Scanner + PDF Report Generator")
    parser.add_argument("url", help="Target website URL (e.g. https://example.com)")
    parser.add_argument("--output", default=None, help="Output PDF filename (default: auto-generated)")
    parser.add_argument("--client", default="Sentinel Security Scans", help="Name to show as 'Prepared by' on the report")
    args = parser.parse_args()

    print("=" * 60)
    print("  WEBSITE SECURITY SCANNER")
    print("=" * 60)
    print()
    print("NOTE: Only scan websites you own or have explicit permission")
    print("to test. This tool performs passive checks only.")
    print()

    scan_result = run_scan(args.url)

    if not args.output:
        safe_name = args.url.replace("https://", "").replace("http://", "").replace("/", "_")
        args.output = f"security_report_{safe_name}.pdf"

    print(f"\n[*] Generating PDF report: {args.output}")
    output_path = generate_pdf_report(scan_result, args.output, prepared_by=args.client)

    print(f"[*] Done! Report saved to: {os.path.abspath(output_path)}")

    # Quick console summary too
    total_findings = sum(len(s["findings"]) for s in scan_result["sections"])
    critical_count = sum(
        1 for s in scan_result["sections"] for f in s["findings"] if f["severity"] == "critical"
    )
    print(f"\n[*] Total findings: {total_findings} | Critical: {critical_count}")


if __name__ == "__main__":
    main()

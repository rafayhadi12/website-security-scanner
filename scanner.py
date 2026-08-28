"""
Website Security Scanner - Core Engine
------------------------------------------
Performs PASSIVE, non-intrusive security checks against a website:
  - SSL/TLS certificate health
  - Missing/misconfigured security headers
  - Common exposed sensitive files (checked via simple GET requests)
  - Server/technology fingerprinting
  - Cookie security flags

IMPORTANT - Scope & Legality:
This tool only makes standard HTTP(S) GET requests - the same kind
your browser makes when you visit a page. It does NOT attempt to
exploit anything, brute-force logins, inject payloads, or bypass any
protection. It is safe to run against sites you own or have explicit
permission to test. Running any scanner against a site you don't
control/have permission for can violate terms of service or law in
many jurisdictions - always get authorization first.

Usage:
    python3 scanner.py https://example.com
"""

import sys
import ssl
import socket
import datetime
import argparse
from urllib.parse import urlparse

import requests

requests.packages.urllib3.disable_warnings()  # we intentionally inspect bad SSL too

TIMEOUT = 8

# Security headers we check for, and what each protects against
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Forces browsers to use HTTPS, preventing downgrade/SSL-stripping attacks.",
    "Content-Security-Policy": "Restricts what scripts/resources can load, mitigating XSS attacks.",
    "X-Frame-Options": "Prevents clickjacking by controlling whether the site can be embedded in an iframe.",
    "X-Content-Type-Options": "Stops browsers from MIME-sniffing responses, reducing certain injection attacks.",
    "Referrer-Policy": "Controls how much referrer information is leaked to other sites.",
    "Permissions-Policy": "Restricts access to browser features like camera, mic, geolocation.",
}

# Common sensitive paths that should never be publicly accessible
SENSITIVE_PATHS = [
    ".env",
    ".git/config",
    ".git/HEAD",
    "wp-config.php.bak",
    "config.php.bak",
    ".DS_Store",
    "backup.zip",
    "backup.sql",
    "database.sql",
    ".htpasswd",
    "phpinfo.php",
    "server-status",
    ".aws/credentials",
    "id_rsa",
]


def normalize_url(url: str) -> str:
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/")


def check_ssl(hostname: str, port: int = 443) -> dict:
    result = {"section": "SSL/TLS Certificate", "findings": []}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

                not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                not_after = not_after.replace(tzinfo=datetime.timezone.utc)
                protocol = ssock.version()
                days_left = (not_after - datetime.datetime.now(datetime.timezone.utc)).days

                if days_left < 0:
                    result["findings"].append({
                        "severity": "critical",
                        "title": "SSL certificate has EXPIRED",
                        "detail": f"Certificate expired on {not_after.date()}. Browsers will show security warnings to all visitors."
                    })
                elif days_left < 14:
                    result["findings"].append({
                        "severity": "high",
                        "title": "SSL certificate expiring soon",
                        "detail": f"Certificate expires in {days_left} days ({not_after.date()}). Renew it soon to avoid an outage."
                    })
                else:
                    result["findings"].append({
                        "severity": "info",
                        "title": "SSL certificate is valid",
                        "detail": f"Valid until {not_after.date()} ({days_left} days remaining). Protocol: {protocol}."
                    })

                if protocol in ("TLSv1", "TLSv1.1"):
                    result["findings"].append({
                        "severity": "high",
                        "title": "Outdated TLS protocol in use",
                        "detail": f"Server is using {protocol}, which is deprecated and considered insecure. Should upgrade to TLS 1.2 or 1.3."
                    })

    except ssl.SSLCertVerificationError as e:
        result["findings"].append({
            "severity": "critical",
            "title": "SSL certificate verification failed",
            "detail": f"Certificate is invalid or untrusted: {e.reason if hasattr(e, 'reason') else str(e)}"
        })
    except socket.timeout:
        result["findings"].append({
            "severity": "info",
            "title": "Could not verify SSL (timeout)",
            "detail": "The SSL check timed out - the server may be slow or blocking the connection."
        })
    except Exception as e:
        result["findings"].append({
            "severity": "info",
            "title": "Could not check SSL/TLS",
            "detail": f"Site may not support HTTPS on port 443, or is unreachable: {e}"
        })

    return result


def check_security_headers(url: str) -> dict:
    result = {"section": "HTTP Security Headers", "findings": []}
    try:
        resp = requests.get(url, timeout=TIMEOUT, verify=False, allow_redirects=True)
        headers = resp.headers

        for header, explanation in SECURITY_HEADERS.items():
            if header not in headers:
                result["findings"].append({
                    "severity": "medium",
                    "title": f"Missing header: {header}",
                    "detail": explanation
                })
            else:
                result["findings"].append({
                    "severity": "info",
                    "title": f"Header present: {header}",
                    "detail": f"Value: {headers[header][:100]}"
                })

        # Server / tech fingerprinting - useful info, low severity by itself
        if "Server" in headers:
            result["findings"].append({
                "severity": "low",
                "title": "Server header discloses software info",
                "detail": f"Server header value: '{headers['Server']}'. Consider hiding detailed version info to reduce fingerprinting risk."
            })
        if "X-Powered-By" in headers:
            result["findings"].append({
                "severity": "low",
                "title": "X-Powered-By header discloses software info",
                "detail": f"Value: '{headers['X-Powered-By']}'. Consider removing this header."
            })

        # Cookie security flags
        for cookie in resp.cookies:
            issues = []
            if not cookie.secure:
                issues.append("missing Secure flag")
            if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie).lower():
                issues.append("missing HttpOnly flag")
            if issues:
                result["findings"].append({
                    "severity": "medium",
                    "title": f"Cookie '{cookie.name}' has weak security flags",
                    "detail": f"Issues: {', '.join(issues)}. This can expose the cookie to theft via XSS or network sniffing."
                })

    except requests.exceptions.RequestException as e:
        result["findings"].append({
            "severity": "info",
            "title": "Could not fetch headers",
            "detail": f"Request failed: {e}"
        })

    return result


def check_exposed_files(base_url: str) -> dict:
    result = {"section": "Exposed Sensitive Files", "findings": []}
    found_any = False

    for path in SENSITIVE_PATHS:
        test_url = f"{base_url}/{path}"
        try:
            resp = requests.get(test_url, timeout=TIMEOUT, verify=False, allow_redirects=False)
            if resp.status_code == 200 and len(resp.content) > 0:
                found_any = True
                result["findings"].append({
                    "severity": "critical",
                    "title": f"Sensitive file may be publicly accessible: /{path}",
                    "detail": f"Received HTTP 200 when requesting this path. Verify manually and restrict access if it's real - this could expose credentials, source code, or backups."
                })
        except requests.exceptions.RequestException:
            continue

    if not found_any:
        result["findings"].append({
            "severity": "info",
            "title": "No common sensitive files found exposed",
            "detail": f"Checked {len(SENSITIVE_PATHS)} common paths (.env, .git, backups, etc) - none were publicly accessible."
        })

    return result


def run_scan(target: str) -> dict:
    url = normalize_url(target)
    parsed = urlparse(url)
    hostname = parsed.hostname

    print(f"[*] Scanning {url} ...")

    report = {
        "target": url,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sections": []
    }

    print("[*] Checking SSL/TLS...")
    report["sections"].append(check_ssl(hostname))

    print("[*] Checking security headers...")
    report["sections"].append(check_security_headers(url))

    print("[*] Checking for exposed sensitive files...")
    report["sections"].append(check_exposed_files(url))

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Passive Website Security Scanner")
    parser.add_argument("url", help="Target website URL (e.g. https://example.com)")
    args = parser.parse_args()

    scan_result = run_scan(args.url)

    print("\n=== SCAN SUMMARY ===")
    for section in scan_result["sections"]:
        print(f"\n-- {section['section']} --")
        for finding in section["findings"]:
            print(f"[{finding['severity'].upper()}] {finding['title']}")

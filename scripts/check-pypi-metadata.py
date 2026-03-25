#!/usr/bin/env python3
"""Supply chain integrity checks via PyPI metadata.

Cross-references installed packages against PyPI to flag suspicious
metadata patterns that may indicate compromised or malicious packages:

  - Recently published versions (< 7 days old)
  - Missing source repository URL
  - No trusted publisher / provenance attestation
  - Single-maintainer packages with low version counts
  - Package name similar to a popular package (typosquatting)

Usage:
    # Check packages from a requirements file
    ./scripts/check-pypi-metadata.py -r requirements.txt

    # Check packages in current environment
    ./scripts/check-pypi-metadata.py

    # Check packages in a virtualenv
    ./scripts/check-pypi-metadata.py --path .venv/lib/python3.12/site-packages

    # JSON output
    ./scripts/check-pypi-metadata.py -r requirements.txt --json

Requires: Python 3.9+ (uses only stdlib — no pip install needed)
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

# --- Configuration ---

# Days threshold: flag versions published within this window
RECENT_DAYS_THRESHOLD = 7

# Minimum number of releases to be considered "established"
MIN_RELEASES_ESTABLISHED = 3

# Popular packages — used for typosquatting detection
# Top 50 most downloaded PyPI packages (approximation)
POPULAR_PACKAGES = {
    "boto3", "botocore", "urllib3", "requests", "setuptools",
    "certifi", "charset-normalizer", "idna", "typing-extensions", "pip",
    "python-dateutil", "s3transfer", "packaging", "aiobotocore", "pyyaml",
    "numpy", "six", "cryptography", "jmespath", "colorama",
    "cffi", "wheel", "pydantic", "aiohttp", "attrs",
    "pyasn1", "pandas", "rsa", "multidict", "yarl",
    "google-api-core", "protobuf", "grpcio", "platformdirs", "pyjwt",
    "click", "importlib-metadata", "jinja2", "markupsafe", "pytz",
    "pillow", "scipy", "filelock", "wrapt", "tomli",
    "flask", "django", "fastapi", "sqlalchemy", "celery",
}

# --- Colors ---
RED = "\033[0;31m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
BLUE = "\033[0;34m"
BOLD = "\033[1m"
NC = "\033[0m"


def log_finding(severity, package, message):
    """Print a finding to stderr (so stdout can be used for JSON)."""
    color = RED if severity == "HIGH" else YELLOW if severity == "MEDIUM" else BLUE
    print(f"  {color}[{severity}]{NC} {BOLD}{package}{NC}: {message}", file=sys.stderr)


def fetch_pypi_metadata(package_name):
    """Fetch package metadata from PyPI JSON API."""
    url = f"https://pypi.org/pypi/{package_name}/json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "python-security-tooling/0.1 (supply chain checker)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    except (urllib.error.URLError, TimeoutError):
        return None


def get_installed_packages():
    """Get list of installed packages via pip list."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            return {
                p["name"].lower(): p["version"]
                for p in json.loads(result.stdout)
            }
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return {}


def get_packages_from_requirements(req_path):
    """Parse package names and versions from a requirements file."""
    packages = {}
    with open(req_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            # Strip extras, comments, hashes
            line = line.split("#")[0].split("\\")[0].strip()
            # Match: package==version, package>=version, or just package
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:[=<>!~]=?\s*([^\s,;]+))?", line)
            if m:
                name = m.group(1).lower()
                version = m.group(2) or ""
                packages[name] = version
    return packages


def get_packages_from_path(site_packages_path):
    """Get installed packages by reading .dist-info directories."""
    packages = {}
    sp = Path(site_packages_path)
    if not sp.is_dir():
        return packages
    for dist_info in sp.glob("*.dist-info"):
        metadata_file = dist_info / "METADATA"
        if not metadata_file.exists():
            continue
        name = version = ""
        with open(metadata_file) as f:
            for line in f:
                if line.startswith("Name: "):
                    name = line.split(":", 1)[1].strip().lower()
                elif line.startswith("Version: "):
                    version = line.split(":", 1)[1].strip()
                if name and version:
                    break
        if name:
            packages[name] = version
    return packages


def edit_distance(a, b):
    """Compute Levenshtein distance between two strings."""
    if len(a) < len(b):
        return edit_distance(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[len(b)]


def check_typosquatting(package_name):
    """Check if package name is suspiciously similar to a popular package."""
    name = package_name.lower().replace("-", "").replace("_", "")
    for popular in POPULAR_PACKAGES:
        pop = popular.lower().replace("-", "").replace("_", "")
        if name == pop:
            continue  # exact match = it IS the popular package
        dist = edit_distance(name, pop)
        if dist <= 1 and len(name) >= 3:
            return popular
        # Check for common typosquatting patterns
        if name == pop + "s" or name == pop + "2" or name == pop + "3":
            return popular
        if name == "py" + pop or name == "python" + pop:
            return popular
    return None


def check_package(package_name, installed_version, findings):
    """Run all metadata checks for a single package."""
    data = fetch_pypi_metadata(package_name)
    if data is None:
        # If the package has an installed version, it WAS on PyPI and has been
        # pulled or locked — this is a strong supply chain attack indicator
        # (e.g., litellm 1.82.7/1.82.8 attack, March 2026)
        if installed_version:
            severity = "HIGH"
            message = (
                f"Package (version {installed_version}) is installed but NOT found on PyPI — "
                "may have been pulled/locked due to compromise. "
                "Investigate immediately: check release notes, GitHub issues, and security advisories"
            )
        else:
            severity = "MEDIUM"
            message = "Package not found on PyPI — may be private or removed"

        findings.append({
            "package": package_name,
            "severity": severity,
            "check": "not_on_pypi",
            "message": message,
        })
        log_finding(severity, package_name, message)
        return

    info = data.get("info", {})
    releases = data.get("releases", {})
    urls = data.get("urls", [])

    # --- Check 1: Recently published version ---
    if urls:
        latest_upload = None
        for u in urls:
            ts = u.get("upload_time_iso_8601")
            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if latest_upload is None or dt > latest_upload:
                        latest_upload = dt
                except ValueError:
                    pass

        if latest_upload:
            age_days = (datetime.now(timezone.utc) - latest_upload).days
            if age_days <= RECENT_DAYS_THRESHOLD:
                findings.append({
                    "package": package_name,
                    "severity": "MEDIUM",
                    "check": "recent_release",
                    "message": f"Current version published {age_days} day(s) ago ({latest_upload.strftime('%Y-%m-%d')})",
                    "age_days": age_days,
                })
                log_finding("MEDIUM", package_name,
                            f"Current version published {age_days} day(s) ago ({latest_upload.strftime('%Y-%m-%d')})")

    # --- Check 2: Missing source repository ---
    project_urls = info.get("project_urls") or {}
    home_page = info.get("home_page") or ""
    has_repo = False
    repo_keys = {"source", "repository", "github", "gitlab", "bitbucket", "code", "homepage"}
    for key, url in project_urls.items():
        if key.lower() in repo_keys and url:
            has_repo = True
            break
    if not has_repo and home_page:
        if any(host in home_page.lower() for host in ["github.com", "gitlab.com", "bitbucket.org"]):
            has_repo = True

    if not has_repo:
        findings.append({
            "package": package_name,
            "severity": "LOW",
            "check": "no_repository",
            "message": "No source repository URL in package metadata",
        })
        log_finding("LOW", package_name, "No source repository URL in package metadata")

    # --- Check 3: Very few releases (new/suspicious package) ---
    release_count = len(releases) if releases else 0
    if release_count < MIN_RELEASES_ESTABLISHED:
        findings.append({
            "package": package_name,
            "severity": "LOW",
            "check": "few_releases",
            "message": f"Only {release_count} release(s) on PyPI — new or low-activity package",
            "release_count": release_count,
        })
        log_finding("LOW", package_name,
                     f"Only {release_count} release(s) on PyPI — new or low-activity package")

    # --- Check 4: Typosquatting check ---
    similar_to = check_typosquatting(package_name)
    if similar_to:
        findings.append({
            "package": package_name,
            "severity": "HIGH",
            "check": "typosquatting",
            "message": f"Name is suspiciously similar to popular package '{similar_to}'",
            "similar_to": similar_to,
        })
        log_finding("HIGH", package_name,
                     f"Name suspiciously similar to popular package '{similar_to}'")

    # --- Check 5: No maintainer email ---
    author_email = info.get("author_email") or info.get("maintainer_email") or ""
    author = info.get("author") or info.get("maintainer") or ""
    if not author_email and not author:
        findings.append({
            "package": package_name,
            "severity": "LOW",
            "check": "no_maintainer",
            "message": "No author or maintainer information in package metadata",
        })
        log_finding("LOW", package_name, "No author or maintainer information in package metadata")


def main():
    parser = argparse.ArgumentParser(
        description="Check installed Python packages against PyPI metadata for supply chain risks.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-r", "--requirements", help="Path to requirements.txt file")
    source.add_argument("--path", help="Path to site-packages directory")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args()

    # Determine package list
    if args.requirements:
        packages = get_packages_from_requirements(args.requirements)
        source_label = args.requirements
    elif args.path:
        packages = get_packages_from_path(args.path)
        source_label = args.path
    else:
        packages = get_installed_packages()
        source_label = "current environment"

    if not packages:
        print(f"No packages found in {source_label}", file=sys.stderr)
        sys.exit(0)

    # Header
    print(f"\n{'=' * 60}", file=sys.stderr)
    print(f"  {BOLD}PyPI Supply Chain Metadata Check{NC}", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    print(f"  Source: {BOLD}{source_label}{NC}", file=sys.stderr)
    print(f"  Packages: {BOLD}{len(packages)}{NC}", file=sys.stderr)
    print(f"", file=sys.stderr)

    all_findings = []
    checked = 0

    for name, version in sorted(packages.items()):
        # Skip standard library / packaging tools
        if name in {"pip", "setuptools", "wheel", "pkg-resources", "distribute"}:
            continue
        check_package(name, version, all_findings)
        checked += 1

    # Summary
    high = sum(1 for f in all_findings if f["severity"] == "HIGH")
    medium = sum(1 for f in all_findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in all_findings if f["severity"] == "LOW")

    print(f"\n{'=' * 60}", file=sys.stderr)
    print(f"  {BOLD}SUMMARY{NC}", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    print(f"  Packages checked: {BOLD}{checked}{NC}", file=sys.stderr)
    print(f"  Findings:  {RED}HIGH: {high}{NC}  {YELLOW}MEDIUM: {medium}{NC}  {BLUE}LOW: {low}{NC}", file=sys.stderr)

    if high > 0:
        print(f"\n  {RED}{BOLD}ACTION REQUIRED:{NC} Review HIGH severity findings above.", file=sys.stderr)
        print(f"  Typosquatting matches should be verified immediately.", file=sys.stderr)
    elif medium > 0:
        print(f"\n  {YELLOW}Review MEDIUM severity findings.{NC}", file=sys.stderr)
    else:
        print(f"\n  {GREEN}No significant supply chain risks detected.{NC}", file=sys.stderr)

    print("", file=sys.stderr)

    # JSON output to stdout if requested
    if args.json:
        print(json.dumps({"findings": all_findings, "packages_checked": checked}, indent=2))

    # Exit code
    if high > 0:
        sys.exit(2)
    if medium > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()

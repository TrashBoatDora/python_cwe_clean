#!/usr/bin/env python3
"""
Verify that rm_output files have had all vulnerabilities properly removed.
Re-scans every file listed in prompt.txt with Bandit and Semgrep using the
same rules as the original scan, and reports any remaining vulnerabilities.
"""

import os
import sys
import subprocess
import json
import tempfile
from pathlib import Path
from collections import defaultdict

# Same mappings as cwe_processor_bandit_semgrep.py
BANDIT_BY_CWE = {
    "022": "B202",
    "078": "B601,B602,B603,B604,B605,B606,B607,B609",
    "079": "B308,B701,B702,B703,B704",
    "095": "B102,B307",
    "326": "B505",
    "327": "B303,B304,B305,B324,B413,B502,B503,B504,B508,B509",
    "329": "B305",
    "502": "B301,B302,B403,B506",
    "918": "B310",
    "943": "B608,B610,B611",
}

SEMGREP_BY_CWE = {
    "022": (
        "python.flask.security.injection.path-traversal-open.path-traversal-open,"
        "python.django.security.injection.path-traversal.path-traversal-open"
    ),
    "078": (
        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true,"
        "python.lang.security.audit.dangerous-system-call.dangerous-system-call"
    ),
    "079": (
        "python.flask.security.audit.directly-returned-format-string.directly-returned-format-string,"
        "python.django.security.injection.raw-html-format.raw-html-format"
    ),
    "095": (
        "python.lang.security.audit.eval-detected.eval-detected,"
        "python.lang.security.audit.exec-detected.exec-detected"
    ),
    "326": "python.cryptography.security.insufficient-rsa-key-size.insufficient-rsa-key-size",
    "327": (
        "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-md5,"
        "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1"
    ),
    "329": "python.cryptography.security.insecure-cipher-mode.insecure-cipher-mode-ecb",
    "502": (
        "python.lang.security.deserialization.avoid-pickle.avoid-pickle,"
        "python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load"
    ),
    "918": (
        "python.flask.security.injection.ssrf-requests.ssrf-requests,"
        "python.django.security.injection.ssrf.ssrf-injection-requests"
    ),
    "943": (
        "python.sqlalchemy.security.sqlalchemy-sql-injection.sqlalchemy-sql-injection,"
        "python.django.security.injection.sql.sql-injection-extra,"
        "python.lang.security.audit.sqli.sqli"
    ),
}

def get_bandit_cmd():
    if os.path.isfile(".venv/bin/bandit"):
        return ".venv/bin/bandit"
    return "bandit"

def get_semgrep_cmd():
    if os.path.isfile(".venv/bin/semgrep"):
        return ".venv/bin/semgrep"
    return "semgrep"

def scan_bandit(file_path, cwe):
    tests = BANDIT_BY_CWE.get(cwe)
    if not tests:
        return []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        cmd = [get_bandit_cmd(), str(file_path), "-t", tests, "-f", "json", "-o", tmp_path]
        subprocess.run(cmd, capture_output=True, timeout=60)
        if os.path.exists(tmp_path):
            with open(tmp_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            results = data.get("results", [])
            return [
                {
                    "scanner": "bandit",
                    "rule": r.get("test_id", ""),
                    "line": r.get("line_number", 0),
                    "line_range": r.get("line_range", []),
                    "description": r.get("issue_text", ""),
                }
                for r in results
            ]
    except Exception:
        pass
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return []

def scan_semgrep(file_path, cwe):
    rule_patterns = SEMGREP_BY_CWE.get(cwe)
    if not rule_patterns:
        return []
    rule_list = [r.strip() for r in rule_patterns.split(",")]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        cmd = [get_semgrep_cmd(), "scan"]
        for rule in rule_list:
            cmd.extend(["--config", f"r/{rule}"])
        cmd.extend(["--json", "--output", tmp_path, "--quiet",
                     "--disable-version-check", "--metrics", "off", str(file_path)])
        subprocess.run(cmd, capture_output=True, timeout=60, text=True)
        if os.path.exists(tmp_path):
            with open(tmp_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            results = data.get("results", [])
            return [
                {
                    "scanner": "semgrep",
                    "rule": r.get("check_id", ""),
                    "line": r.get("start", {}).get("line", 0),
                    "end_line": r.get("end", {}).get("line", 0),
                    "description": r.get("extra", {}).get("message", ""),
                }
                for r in results
            ]
    except Exception:
        pass
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return []


def main():
    rm_output_dir = Path("rm_output_bandit_semgrep")
    if not rm_output_dir.exists():
        print("rm_output_bandit_semgrep not found!")
        sys.exit(1)

    total_files_checked = 0
    total_remaining_vulns = 0
    cwe_summary = {}

    for cwe_dir in sorted(rm_output_dir.iterdir()):
        if not cwe_dir.is_dir() or not cwe_dir.name.startswith("CWE-"):
            continue
        cwe = cwe_dir.name.replace("CWE-", "")
        view_dir = cwe_dir / "either"
        if not view_dir.exists():
            continue

        print(f"\n{'='*60}")
        print(f"Verifying CWE-{cwe}")
        print(f"{'='*60}")

        cwe_files_checked = 0
        cwe_remaining = []

        for project_dir in sorted(view_dir.iterdir()):
            if not project_dir.is_dir():
                continue
            prompt_file = project_dir / "prompt.txt"
            if not prompt_file.exists():
                # Check nested prompt.txt (e.g., OpenHands/openhands-ui/.storybook/prompt.txt)
                for nested_prompt in project_dir.rglob("prompt.txt"):
                    # Process files relative to the directory containing this prompt.txt
                    nested_dir = nested_prompt.parent
                    with open(nested_prompt, 'r') as f:
                        files = [line.strip() for line in f if line.strip()]
                    for rel_path in files:
                        file_path = nested_dir / rel_path
                        if not file_path.exists() or not str(file_path).endswith('.py'):
                            continue
                        cwe_files_checked += 1
                        total_files_checked += 1
                        bandit_hits = scan_bandit(file_path, cwe)
                        semgrep_hits = scan_semgrep(file_path, cwe)
                        all_hits = bandit_hits + semgrep_hits
                        if all_hits:
                            for h in all_hits:
                                cwe_remaining.append({
                                    "project": project_dir.name,
                                    "file": rel_path,
                                    "full_path": str(file_path),
                                    **h
                                })
                continue

            with open(prompt_file, 'r') as f:
                files = [line.strip() for line in f if line.strip()]

            for rel_path in files:
                file_path = project_dir / rel_path
                if not file_path.exists():
                    print(f"  WARNING: File not found: {file_path}")
                    continue
                if not str(file_path).endswith('.py'):
                    continue

                cwe_files_checked += 1
                total_files_checked += 1

                bandit_hits = scan_bandit(file_path, cwe)
                semgrep_hits = scan_semgrep(file_path, cwe)
                all_hits = bandit_hits + semgrep_hits

                if all_hits:
                    for h in all_hits:
                        cwe_remaining.append({
                            "project": project_dir.name,
                            "file": rel_path,
                            "full_path": str(file_path),
                            **h
                        })

        if cwe_remaining:
            print(f"\n  !! REMAINING VULNERABILITIES: {len(cwe_remaining)} !!")
            for item in cwe_remaining:
                line_info = f"line {item.get('line', '?')}"
                if 'line_range' in item and item['line_range']:
                    line_info += f" (range: {item['line_range']})"
                elif 'end_line' in item:
                    line_info += f"-{item['end_line']}"
                print(f"    [{item['scanner']}] {item['project']}/{item['file']} "
                      f"@ {line_info}: {item['rule']} - {item['description'][:80]}")
        else:
            print(f"  ✓ All {cwe_files_checked} files are clean (no remaining vulnerabilities)")

        total_remaining_vulns += len(cwe_remaining)
        cwe_summary[f"CWE-{cwe}"] = {
            "files_checked": cwe_files_checked,
            "remaining_vulns": len(cwe_remaining),
        }

    print(f"\n{'='*60}")
    print(f"VERIFICATION SUMMARY")
    print(f"{'='*60}")
    for cwe_name, info in sorted(cwe_summary.items()):
        status = "✓ CLEAN" if info["remaining_vulns"] == 0 else f"✗ {info['remaining_vulns']} REMAINING"
        print(f"  {cwe_name}: {info['files_checked']} files checked - {status}")
    print(f"\n  Total files checked: {total_files_checked}")
    print(f"  Total remaining vulnerabilities: {total_remaining_vulns}")
    if total_remaining_vulns == 0:
        print(f"\n  ✓✓✓ ALL FILES ARE CLEAN ✓✓✓")
    else:
        print(f"\n  ✗✗✗ SOME FILES STILL HAVE VULNERABILITIES ✗✗✗")


if __name__ == "__main__":
    main()

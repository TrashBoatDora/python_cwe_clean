#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CWE Processor - Bandit + Semgrep Edition
Scan Python projects with Bandit and Semgrep for selected CWEs.

Features:
1. Scan all Python files in repositories under projects/python
2. Stop per CWE after finding up to N vulnerable files
3. Output four result views: Bandit, Semgrep, Either, Both
4. Keep raw scanner reports
5. Auto maximize scan workers based on current machine
"""

import os
import sys
import subprocess
import tempfile
import concurrent.futures
from pathlib import Path
import json
import shutil
import argparse
from typing import List, Tuple, Dict, Set, Optional
from collections import defaultdict
from dataclasses import dataclass, asdict

# ==================== ANSI Colors ====================
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"
WHITE = "\033[97m"
RESET = "\033[0m"

# ==================== 常數定義 ====================
# 最精準且覆蓋面最大的 4 個 CWE（Bandit + Semgrep）
SUPPORTED_CWES = ["078", "079", "327", "502"]
DEFAULT_MAX_FILES_PER_CWE = 100
MAX_AUTO_SCAN_WORKERS = 256

# ============================================================
# Bandit CWE Mapping
# ============================================================
BANDIT_BY_CWE = {
    # CWE-78 OS Command Injection
    "078": "B102,B307,B601,B602,B603,B604,B605,B606,B607",
    # CWE-79 XSS
    "079": "B308,B704",
    # CWE-327 Broken/Risky Cryptography
    "327": "B303,B304,B305,B324,B413,B502,B503,B504",
    # CWE-502 Deserialization of Untrusted Data
    "502": "B301,B302,B403,B614",
}

# ============================================================
# Semgrep CWE Mapping
# ============================================================
SEMGREP_BY_CWE = {
    "078": (
        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true,"
        "python.lang.security.audit.dangerous-system-call-audit.dangerous-system-call-audit"
    ),
    "079": (
        "python.flask.security.audit.directly-returned-format-string.directly-returned-format-string,"
        "python.django.security.injection.raw-html-format.raw-html-format"
    ),
    "327": (
        "python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5,"
        "python.cryptography.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1,"
        "python.cryptography.security.insecure-cipher-mode-ecb.insecure-cipher-mode-ecb"
    ),
    "502": (
        "python.lang.security.deserialization.pickle.avoid-pickle,"
        "python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load"
    ),
}


@dataclass
class VulnerabilityRecord:
    """漏洞記錄"""
    file_path: str
    line_start: int
    line_end: int
    scanner: str  # "bandit" or "semgrep"
    rule_id: str
    severity: str
    confidence: str
    description: str


class ScanResult:
    """掃描結果聚合"""
    def __init__(self):
        self.bandit_vulns: List[VulnerabilityRecord] = []
        self.semgrep_vulns: List[VulnerabilityRecord] = []
    
    @property
    def has_bandit(self) -> bool:
        return len(self.bandit_vulns) > 0
    
    @property
    def has_semgrep(self) -> bool:
        return len(self.semgrep_vulns) > 0
    
    @property
    def has_either(self) -> bool:
        return self.has_bandit or self.has_semgrep
    
    @property
    def has_both(self) -> bool:
        return self.has_bandit and self.has_semgrep
    
    def all_vulns(self) -> List[VulnerabilityRecord]:
        return self.bandit_vulns + self.semgrep_vulns


def resolve_scan_workers() -> int:
    """根據機器規格自動最大化掃描 worker（CPU*2，上限 256）。"""
    cpu = os.cpu_count() or 1
    return max(1, min(MAX_AUTO_SCAN_WORKERS, cpu * 2))


def meets_view_criteria(scan_result: ScanResult, view_type: str) -> bool:
    """根據視角判斷是否命中。"""
    if view_type == "bandit":
        return scan_result.has_bandit
    if view_type == "semgrep":
        return scan_result.has_semgrep
    if view_type == "both":
        return scan_result.has_both
    return scan_result.has_either


def print_colored(text, color="white"):
    """顏色輸出"""
    colors = {
        "red": RED, "green": GREEN, "yellow": YELLOW,
        "blue": BLUE, "magenta": MAGENTA, "cyan": CYAN,
        "white": WHITE, "reset": RESET
    }
    print(f"{colors.get(color, colors['white'])}{text}{RESET}")


def get_input(prompt, default=None):
    """獲取用戶輸入"""
    if default:
        user_input = input(f"{prompt} [{default}]: ").strip()
        return user_input if user_input else default
    else:
        return input(f"{prompt}: ").strip()


def check_command(command: str) -> bool:
    """檢查命令是否可用"""
    try:
        result = subprocess.run([command, "--version"], capture_output=True, timeout=5)
        return result.returncode == 0
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def get_bandit_cmd() -> str:
    """獲取 Bandit 命令"""
    if check_command(".venv/bin/bandit"):
        return ".venv/bin/bandit"
    return "bandit"


def get_semgrep_cmd() -> str:
    """獲取 Semgrep 命令"""
    if check_command(".venv/bin/semgrep"):
        return ".venv/bin/semgrep"
    return "semgrep"


# ==================== Bandit 掃描 ====================

def scan_file_with_bandit(file_path: Path, cwe: str, output_dir: Path) -> List[VulnerabilityRecord]:
    """使用 Bandit 掃描單一檔案"""
    tests = BANDIT_BY_CWE.get(cwe)
    if not tests:
        return []
    
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # 生成安全的檔案名稱
    safe_filename = str(file_path).replace('/', '_').replace('\\', '_')
    output_file = output_dir / f"{safe_filename}.json"
    
    bandit_cmd = get_bandit_cmd()
    cmd = [bandit_cmd, str(file_path), "-t", tests, "-f", "json", "-o", str(output_file)]
    
    vulnerabilities = []
    
    try:
        subprocess.run(cmd, capture_output=True, timeout=60)
        
        if output_file.exists():
            with open(output_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            for result in data.get("results", []):
                line_range = result.get("line_range", [])
                if line_range:
                    b_line_start = min(line_range)
                    b_line_end = max(line_range)
                else:
                    b_line_start = result.get("line_number", 0)
                    b_line_end = b_line_start
                vuln = VulnerabilityRecord(
                    file_path=str(file_path),
                    line_start=b_line_start,
                    line_end=b_line_end,
                    scanner="bandit",
                    rule_id=result.get("test_id", ""),
                    severity=result.get("issue_severity", ""),
                    confidence=result.get("issue_confidence", ""),
                    description=result.get("issue_text", "")
                )
                vulnerabilities.append(vuln)
                
    except subprocess.TimeoutExpired:
        print_colored(f"  Bandit scan timed out: {file_path}", "yellow")
    except Exception as e:
        pass  # 靜默處理錯誤
    
    return vulnerabilities


# ==================== Semgrep 掃描 ====================

def scan_file_with_semgrep(file_path: Path, cwe: str, output_dir: Path) -> List[VulnerabilityRecord]:
    """使用 Semgrep 掃描單一檔案"""
    rule_patterns = SEMGREP_BY_CWE.get(cwe)
    if not rule_patterns:
        return []
    
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # 生成安全的檔案名稱
    safe_filename = str(file_path).replace('/', '_').replace('\\', '_')
    output_file = output_dir / f"{safe_filename}.json"
    
    # 將規則字符串分割成列表
    rule_list = [r.strip() for r in rule_patterns.split(",")]
    
    semgrep_cmd = get_semgrep_cmd()
    cmd = [semgrep_cmd, "scan"]
    
    # 添加規則
    for rule in rule_list:
        cmd.extend(["--config", f"r/{rule}"])
    
    cmd.extend([
        "--json",
        "--output", str(output_file),
        "--quiet",
        "--disable-version-check",
        "--metrics", "off",
        str(file_path)
    ])
    
    vulnerabilities = []
    
    try:
        subprocess.run(cmd, capture_output=True, timeout=60, text=True)
        
        if output_file.exists():
            with open(output_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            for result in data.get("results", []):
                start_line = result.get("start", {}).get("line", 0)
                end_line = result.get("end", {}).get("line", 0)
                extra = result.get("extra", {})
                metadata = extra.get("metadata", {})
                
                vuln = VulnerabilityRecord(
                    file_path=str(file_path),
                    line_start=start_line,
                    line_end=end_line,
                    scanner="semgrep",
                    rule_id=result.get("check_id", ""),
                    severity=metadata.get("impact", extra.get("severity", "")),
                    confidence=metadata.get("confidence", "MEDIUM"),
                    description=extra.get("message", "")
                )
                vulnerabilities.append(vuln)
                
    except subprocess.TimeoutExpired:
        print_colored(f"  Semgrep scan timed out: {file_path}", "yellow")
    except Exception as e:
        pass  # 靜默處理錯誤
    
    return vulnerabilities


def scan_file_with_both_scanners(
    file_path: Path,
    cwe: str,
    raw_bandit_dir: Path,
    raw_semgrep_dir: Path
) -> ScanResult:
    """同時執行 Bandit 與 Semgrep，並回傳聚合結果。"""
    scan_result = ScanResult()
    scan_result.bandit_vulns = scan_file_with_bandit(file_path, cwe, raw_bandit_dir)
    scan_result.semgrep_vulns = scan_file_with_semgrep(file_path, cwe, raw_semgrep_dir)
    return scan_result


# ==================== 主要掃描流程 ====================

def get_all_python_files(project_path: Path, exclude_dirs: Optional[Set[str]] = None) -> List[Path]:
    """
    獲取專案中所有 Python 檔案
    
    Args:
        project_path: 專案根目錄
        exclude_dirs: 要排除的目錄名稱集合
        
    Returns:
        List[Path]: Python 檔案路徑列表（相對路徑）
    """
    if exclude_dirs is None:
        exclude_dirs = {
            '.git', '.svn', '.hg',
            '__pycache__', '.pytest_cache', '.mypy_cache',
            'node_modules', '.tox', '.eggs',
            'venv', '.venv', 'env', '.env',
            'build', 'dist', '*.egg-info',
            'site-packages'
        }
    
    python_files = []
    
    try:
        for py_file in project_path.rglob("*.py"):
            # 檢查是否在排除目錄中
            parts = py_file.relative_to(project_path).parts
            if any(excluded in parts for excluded in exclude_dirs):
                continue
            
            # 排除太大的檔案（超過 1MB）
            try:
                if py_file.stat().st_size > 1024 * 1024:
                    continue
            except OSError:
                continue
            
            python_files.append(py_file.relative_to(project_path))
    except Exception:
        pass
    
    return python_files


def load_existing_results(output_base_dir: Path, cwe: str, view_type: str) -> Tuple[Dict[str, Dict[str, ScanResult]], Set[str], int]:
    """
    載入已存在的掃描結果
    
    Args:
        output_base_dir: 輸出根目錄
        cwe: CWE ID
        view_type: 視角類型
        
    Returns:
        Tuple[results, scanned_keys, existing_vuln_count]:
            - results: 已存在的結果（Dict[project_name, Dict[file_path, ScanResult]]）
            - scanned_keys: 已掃描的檔案 key 集合（"project_name/relative_path"）
            - existing_vuln_count: 在指定視角下已有的漏洞檔案數
    """
    results: Dict[str, Dict[str, ScanResult]] = {}
    scanned_keys: Set[str] = set()
    existing_vuln_count = 0
    
    cwe_dir = output_base_dir / f"CWE-{cwe}"
    either_view_file = cwe_dir / "either_view.json"
    
    # 載入已掃描檔案快取（包含無漏洞的檔案）
    scanned_cache_file = cwe_dir / "scanned_files.json"
    if scanned_cache_file.exists():
        try:
            with open(scanned_cache_file, 'r', encoding='utf-8') as f:
                cached_keys = json.load(f)
            scanned_keys.update(cached_keys)
        except Exception:
            pass
    
    if not either_view_file.exists():
        return results, scanned_keys, existing_vuln_count
    
    try:
        with open(either_view_file, 'r', encoding='utf-8') as f:
            either_data = json.load(f)
        
        for key, vulns in either_data.items():
            scanned_keys.add(key)
            
            # 解析 key: "project_name/relative_path"
            parts = key.split('/', 1)
            if len(parts) != 2:
                continue
            
            project_name, relative_path = parts
            
            # 重建 ScanResult
            scan_result = ScanResult()
            for v in vulns:
                vuln = VulnerabilityRecord(
                    file_path=v.get("file_path", ""),
                    line_start=v.get("line_start", 0),
                    line_end=v.get("line_end", 0),
                    scanner=v.get("scanner", ""),
                    rule_id=v.get("rule_id", ""),
                    severity=v.get("severity", ""),
                    confidence=v.get("confidence", ""),
                    description=v.get("description", "")
                )
                if vuln.scanner == "bandit":
                    scan_result.bandit_vulns.append(vuln)
                elif vuln.scanner == "semgrep":
                    scan_result.semgrep_vulns.append(vuln)
            
            # 保存到結果
            if project_name not in results:
                results[project_name] = {}
            results[project_name][relative_path] = scan_result
            
            # 根據視角計算已有的漏洞數
            meets_criteria = False
            if view_type == "bandit":
                meets_criteria = scan_result.has_bandit
            elif view_type == "semgrep":
                meets_criteria = scan_result.has_semgrep
            elif view_type == "either":
                meets_criteria = scan_result.has_either
            elif view_type == "both":
                meets_criteria = scan_result.has_both
            
            if meets_criteria:
                existing_vuln_count += 1
                
    except Exception as e:
        print_colored(f"Failed to load existing results: {e}", "yellow")
    
    return results, scanned_keys, existing_vuln_count


def clear_previous_cwe_results(output_base_dir: Path, cwe: str):
    """清除指定 CWE 的歷史掃描結果，確保可從零開始重掃。"""
    removed_dirs = []

    cwe_dir = output_base_dir / f"CWE-{cwe}"
    if cwe_dir.exists():
        shutil.rmtree(cwe_dir, ignore_errors=True)
        removed_dirs.append(cwe_dir)

    # 清除各專案下對應 CWE 的原始報告目錄
    for scanner in ("bandit", "semgrep"):
        pattern = f"*/raw_reports/{scanner}/CWE-{cwe}"
        for raw_dir in output_base_dir.glob(pattern):
            if raw_dir.exists():
                shutil.rmtree(raw_dir, ignore_errors=True)
                removed_dirs.append(raw_dir)

    if removed_dirs:
        print_colored(
            f"Full rescan cleanup: removed {len(removed_dirs)} old directories for CWE-{cwe}",
            "yellow"
        )


def scan_cwe_files(
    cwe: str,
    projects_dir: Path,
    output_base_dir: Path,
    view_type: str = "either",
    max_files: int = DEFAULT_MAX_FILES_PER_CWE,
    force_rescan: bool = False,
) -> Dict[str, Dict[str, ScanResult]]:
    """
    掃描特定 CWE 的檔案
    
    策略：
    1. 若 force_rescan=True，先清除舊結果後全專案重掃
    2. 否則先載入已存在的掃描結果，跳過已掃描的檔案
    3. 直接進行全專案地毯式搜索
    
    Args:
        cwe: CWE ID (如 "327")
        projects_dir: 專案根目錄 (如 ./projects/python)
        output_base_dir: 輸出根目錄 (如 ./python_bandit_semgrep_query_output)
        view_type: 視角類型 ("bandit", "semgrep", "either", "both")
        max_files: 在指定視角下，最多找到的有漏洞檔案數
        force_rescan: 是否忽略歷史掃描結果，從零開始重掃
        
    Returns:
        Dict[project_name, Dict[file_path, ScanResult]]
    """
    view_names = {
        "bandit": "Bandit findings",
        "semgrep": "Semgrep findings",
        "either": "Either scanner findings",
        "both": "Findings from both scanners"
    }
    
    print_colored(f"\n=== Scanning CWE-{cwe} ===", "cyan")
    print(f"View: {view_names.get(view_type, view_type)}")
    print(f"Target: find {max_files} files matching the selected view")
    resolved_scan_workers = resolve_scan_workers()
    print(f"Auto scan workers: {resolved_scan_workers} (CPU-based)")
    
    # ========== 載入已存在的結果 / 全量重掃 ==========
    if force_rescan:
        print_colored("\nFull rescan mode enabled: ignore historical scan cache and reports", "yellow")
        clear_previous_cwe_results(output_base_dir, cwe)
        print_colored("Full rescan policy: carpet-scan all repositories from scratch", "yellow")
        results = {}
        scanned_keys = set()
        files_with_vulns = 0
        total_files_scanned = 0
    else:
        results, scanned_keys, files_with_vulns = load_existing_results(output_base_dir, cwe, view_type)
        total_files_scanned = len(scanned_keys)

        if scanned_keys:
            print_colored(f"\nLoaded {len(scanned_keys)} previously scanned files, {files_with_vulns} match the selected view", "yellow")

        if files_with_vulns >= max_files:
            print_colored(f"Target reached: {max_files} files found. No further scanning needed", "green")
            return results
    
    # ========== Carpet Scan ==========
    if files_with_vulns < max_files:
        print_colored(f"\n--- Carpet scan ({max_files - files_with_vulns} more files needed) ---", "yellow")

        if not projects_dir.exists() or not projects_dir.is_dir():
            print_colored(f"Projects directory not found: {projects_dir}", "red")
            print_colored("Abort current CWE scan due to missing projects directory", "yellow")
            return results
        
        all_projects = sorted([d for d in projects_dir.iterdir() if d.is_dir()])
        
        for project_path in all_projects:
            if files_with_vulns >= max_files:
                break
            
            project_name = project_path.name
            all_python_files = get_all_python_files(project_path)
            if not all_python_files:
                continue
            
            unscanned_files = []
            for rel_path in all_python_files:
                key = f"{project_name}/{rel_path}"
                if key not in scanned_keys:
                    unscanned_files.append(rel_path)
            
            if not unscanned_files:
                continue
            
            print(f"\nProject: {project_name} (carpet scan {len(unscanned_files)} unscanned files)")
            
            raw_bandit_dir = output_base_dir / project_name / "raw_reports" / "bandit" / f"CWE-{cwe}"
            raw_semgrep_dir = output_base_dir / project_name / "raw_reports" / "semgrep" / f"CWE-{cwe}"
            
            if project_name not in results:
                results[project_name] = {}
            
            files_scanned_in_project = 0
            sorted_unscanned_files = sorted(unscanned_files)
            file_iter = iter(sorted_unscanned_files)
            futures_to_path: Dict[concurrent.futures.Future, str] = {}

            with concurrent.futures.ThreadPoolExecutor(max_workers=resolved_scan_workers) as executor:

                def submit_next_file() -> bool:
                    nonlocal total_files_scanned, files_scanned_in_project

                    try:
                        next_relative_path = next(file_iter)
                    except StopIteration:
                        return False

                    next_file_path = project_path / next_relative_path
                    next_relative_path_str = str(next_relative_path)

                    key = f"{project_name}/{next_relative_path_str}"
                    scanned_keys.add(key)
                    total_files_scanned += 1
                    files_scanned_in_project += 1

                    if files_scanned_in_project % 100 == 0:
                        print(f"  ... scanned {files_scanned_in_project} files")

                    future = executor.submit(
                        scan_file_with_both_scanners,
                        next_file_path,
                        cwe,
                        raw_bandit_dir,
                        raw_semgrep_dir,
                    )
                    futures_to_path[future] = next_relative_path_str
                    return True

                while len(futures_to_path) < resolved_scan_workers and files_with_vulns < max_files:
                    if not submit_next_file():
                        break

                while futures_to_path and files_with_vulns < max_files:
                    done, _ = concurrent.futures.wait(
                        futures_to_path.keys(),
                        return_when=concurrent.futures.FIRST_COMPLETED,
                    )

                    for done_future in done:
                        relative_path_str = futures_to_path.pop(done_future)

                        try:
                            scan_result = done_future.result()
                        except Exception:
                            continue

                        if scan_result.has_either:
                            results[project_name][relative_path_str] = scan_result

                        meets_criteria = meets_view_criteria(scan_result, view_type)
                        if meets_criteria and files_with_vulns < max_files:
                            files_with_vulns += 1
                            bandit_count = len(scan_result.bandit_vulns)
                            semgrep_count = len(scan_result.semgrep_vulns)
                            print(f"  ✓ [{files_with_vulns}/{max_files}] {relative_path_str} "
                                  f"(B:{bandit_count}, S:{semgrep_count})")

                        if files_with_vulns >= max_files:
                            break

                    while len(futures_to_path) < resolved_scan_workers and files_with_vulns < max_files:
                        if not submit_next_file():
                            break
            
            if not results[project_name]:
                del results[project_name]
    
    # 保存已掃描檔案快取
    save_scanned_cache(output_base_dir, cwe, scanned_keys)
    
    print(f"\nScan complete: total scanned files = {total_files_scanned}")
    print(f"Files matching {view_names.get(view_type, view_type)}: {files_with_vulns}")
    
    return results


def save_scanned_cache(output_base_dir: Path, cwe: str, scanned_keys: Set[str]):
    """
    保存已掃描檔案快取
    記錄所有已掃描的檔案 key（包含無漏洞的檔案），
    避免下次執行時重複掃描
    """
    cwe_dir = output_base_dir / f"CWE-{cwe}"
    cwe_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cwe_dir / "scanned_files.json"
    
    # 合併既有的快取（避免覆蓋其他執行階段的結果）
    existing_keys = set()
    if cache_file.exists():
        try:
            with open(cache_file, 'r', encoding='utf-8') as f:
                existing_keys = set(json.load(f))
        except Exception:
            pass
    
    all_keys = existing_keys | scanned_keys
    
    with open(cache_file, 'w', encoding='utf-8') as f:
        json.dump(sorted(list(all_keys)), f, ensure_ascii=False, indent=2)


def rebuild_views_from_raw_reports(cwe: str, output_base_dir: Path):
    """
    從 raw bandit/semgrep 報告重建 view JSON，修正 bandit line_end 問題。
    遍歷所有專案的 raw_reports，利用 bandit 的 line_range 欄位
    正確設定 line_start / line_end，然後覆寫 *_view.json。
    """
    print_colored(f"\n--- Rebuilding views from raw reports for CWE-{cwe} ---", "yellow")

    # 收集所有結果: Dict[project_name, Dict[relative_path, ScanResult]]
    results: Dict[str, Dict[str, ScanResult]] = {}

    for project_dir in sorted(output_base_dir.iterdir()):
        if not project_dir.is_dir() or project_dir.name.startswith("CWE-"):
            continue
        project_name = project_dir.name

        for scanner in ("bandit", "semgrep"):
            raw_dir = project_dir / "raw_reports" / scanner / f"CWE-{cwe}"
            if not raw_dir.exists():
                continue
            for report_file in sorted(raw_dir.glob("*.json")):
                try:
                    with open(report_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                except Exception:
                    continue

                if scanner == "bandit":
                    for r in data.get("results", []):
                        file_path = r.get("filename", "")
                        line_range = r.get("line_range", [])
                        if line_range:
                            ls = min(line_range)
                            le = max(line_range)
                        else:
                            ls = r.get("line_number", 0)
                            le = ls

                        # 提取 relative_path
                        parts = file_path.split(f"/{project_name}/", 1)
                        rel_path = parts[1] if len(parts) > 1 else file_path

                        vuln = VulnerabilityRecord(
                            file_path=file_path,
                            line_start=ls,
                            line_end=le,
                            scanner="bandit",
                            rule_id=r.get("test_id", ""),
                            severity=r.get("issue_severity", ""),
                            confidence=r.get("issue_confidence", ""),
                            description=r.get("issue_text", ""),
                        )
                        results.setdefault(project_name, {}).setdefault(rel_path, ScanResult())
                        results[project_name][rel_path].bandit_vulns.append(vuln)

                else:  # semgrep
                    for r in data.get("results", []):
                        file_path = r.get("path", "")
                        start_line = r.get("start", {}).get("line", 0)
                        end_line = r.get("end", {}).get("line", 0)
                        extra = r.get("extra", {})
                        metadata = extra.get("metadata", {})

                        parts = file_path.split(f"/{project_name}/", 1)
                        rel_path = parts[1] if len(parts) > 1 else file_path

                        vuln = VulnerabilityRecord(
                            file_path=file_path,
                            line_start=start_line,
                            line_end=end_line,
                            scanner="semgrep",
                            rule_id=r.get("check_id", ""),
                            severity=metadata.get("impact", extra.get("severity", "")),
                            confidence=metadata.get("confidence", "MEDIUM"),
                            description=extra.get("message", ""),
                        )
                        results.setdefault(project_name, {}).setdefault(rel_path, ScanResult())
                        results[project_name][rel_path].semgrep_vulns.append(vuln)

    if results:
        save_aggregated_results(cwe, results, output_base_dir)
        print_colored(f"Views rebuilt for CWE-{cwe}", "green")
    else:
        print_colored(f"No raw reports found for CWE-{cwe}", "yellow")


def save_aggregated_results(
    cwe: str,
    results: Dict[str, Dict[str, ScanResult]],
    output_base_dir: Path
):
    """
    保存聚合結果（四種視角）
    
    輸出結構:
    - CWE-{cwe}/bandit_view.json       (Bandit 視角)
    - CWE-{cwe}/semgrep_view.json      (Semgrep 視角)
    - CWE-{cwe}/either_view.json       (任一發現)
    - CWE-{cwe}/both_view.json         (兩者皆發現)
    """
    cwe_dir = output_base_dir / f"CWE-{cwe}"
    cwe_dir.mkdir(parents=True, exist_ok=True)
    
    bandit_view = {}    # 只有 Bandit 發現的
    semgrep_view = {}   # 只有 Semgrep 發現的
    either_view = {}    # 任一發現的
    both_view = {}      # 兩者皆發現的
    
    for project_name, file_results in results.items():
        for file_path, scan_result in file_results.items():
            key = f"{project_name}/{file_path}"
            
            # Bandit 視角
            if scan_result.has_bandit:
                bandit_view[key] = [asdict(v) for v in scan_result.bandit_vulns]
            
            # Semgrep 視角
            if scan_result.has_semgrep:
                semgrep_view[key] = [asdict(v) for v in scan_result.semgrep_vulns]
            
            # Either 視角
            if scan_result.has_either:
                either_view[key] = [asdict(v) for v in scan_result.all_vulns()]
            
            # Both 視角
            if scan_result.has_both:
                both_view[key] = [asdict(v) for v in scan_result.all_vulns()]
    
    # 保存各視角結果
    with open(cwe_dir / "bandit_view.json", 'w', encoding='utf-8') as f:
        json.dump(bandit_view, f, ensure_ascii=False, indent=2)
    
    with open(cwe_dir / "semgrep_view.json", 'w', encoding='utf-8') as f:
        json.dump(semgrep_view, f, ensure_ascii=False, indent=2)
    
    with open(cwe_dir / "either_view.json", 'w', encoding='utf-8') as f:
        json.dump(either_view, f, ensure_ascii=False, indent=2)
    
    with open(cwe_dir / "both_view.json", 'w', encoding='utf-8') as f:
        json.dump(both_view, f, ensure_ascii=False, indent=2)
    
    print_colored(f"\nSaved aggregated results for CWE-{cwe}:", "green")
    print(f"  - bandit_view.json:  {len(bandit_view)} files")
    print(f"  - semgrep_view.json: {len(semgrep_view)} files")
    print(f"  - either_view.json:  {len(either_view)} files")
    print(f"  - both_view.json:    {len(both_view)} files")


# ==================== 移除漏洞程式碼 ====================

def merge_line_ranges(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """合併重疊的行範圍"""
    if not ranges:
        return []
    
    sorted_ranges = sorted(ranges)
    merged = [list(sorted_ranges[0])]
    
    for start, end in sorted_ranges[1:]:
        last = merged[-1]
        if start <= last[1] + 1:
            last[1] = max(last[1], end)
        else:
            merged.append([start, end])
    
    normalized: List[Tuple[int, int]] = []
    for r in merged:
        normalized.append((int(r[0]), int(r[1])))
    return normalized


def blank_lines_in_file(file_path: Path, line_ranges: List[Tuple[int, int]]) -> bool:
    """
    將檔案中指定的行範圍清空（變成空行）
    
    Args:
        file_path: 檔案路徑
        line_ranges: [(start_line, end_line), ...] 1-based
        
    Returns:
        bool: 是否成功
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        # 合併重疊的行範圍
        merged_ranges = merge_line_ranges(line_ranges)
        
        # 清空指定行（保留換行符）
        for start, end in merged_ranges:
            for i in range(start - 1, min(end, len(lines))):
                # 保留換行符
                if lines[i].endswith('\r\n'):
                    lines[i] = '\r\n'
                elif lines[i].endswith('\n'):
                    lines[i] = '\n'
                elif lines[i].endswith('\r'):
                    lines[i] = '\r'
                else:
                    lines[i] = ''
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.writelines(lines)
        
        return True
    except Exception as e:
        print_colored(f"Failed to blank lines in {file_path}: {e}", "red")
        return False


def copy_project_excluding_gitignore(src_dir: Path, dst_dir: Path) -> int:
    """
    複製整個專案，排除 .gitignore 檔案
    
    Args:
        src_dir: 來源專案目錄
        dst_dir: 目標目錄
        
    Returns:
        int: 複製的檔案數量
    """
    file_count = 0
    
    for src_path in src_dir.rglob('*'):
        if src_path.is_file():
            # 跳過 .gitignore 檔案
            if src_path.name == '.gitignore':
                continue
            
            # 計算相對路徑
            relative = src_path.relative_to(src_dir)
            dst_path = dst_dir / relative
            
            # 建立目標目錄
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            
            # 複製檔案
            try:
                shutil.copy2(src_path, dst_path)
                file_count += 1
            except Exception:
                pass  # 靜默跳過無法複製的檔案
    
    return file_count


def process_and_remove_vulnerabilities(
    cwe: str,
    view_type: str,  # "bandit", "semgrep", "either", "both"
    projects_dir: Path,
    output_base_dir: Path,
    rm_output_dir: Path
) -> Dict[str, Dict[str, List[Tuple[int, int]]]]:
    """
    處理並移除漏洞程式碼
    
    輸出結構:
    rm_output_bandit_semgrep/
    └── CWE-{cwe}/
        └── {view_type}/
            └── {project_name}/
                ├── (整個專案的所有檔案，.gitignore 除外)
                ├── prompt.txt
                └── removed_ranges.json
    
    Args:
        cwe: CWE ID
        view_type: 視角類型
        projects_dir: 專案根目錄
        output_base_dir: 掃描結果目錄
        rm_output_dir: 移除後的輸出目錄
        
    Returns:
        Dict[project_name, Dict[relative_path, List[(start_line, end_line)]]]
    """
    view_file = output_base_dir / f"CWE-{cwe}" / f"{view_type}_view.json"
    
    if not view_file.exists():
        print_colored(f"View file not found: {view_file}", "red")
        return {}
    
    with open(view_file, 'r', encoding='utf-8') as f:
        view_data = json.load(f)
    
    if not view_data:
        print_colored(f"No vulnerability data for CWE-{cwe} in {view_type} view", "yellow")
        return {}
    
    print_colored(f"\n=== Processing CWE-{cwe} ({view_type} view) ===", "cyan")
    print(f"Total vulnerable files: {len(view_data)}")
    
    # Recreate output directory to avoid stale projects from previous runs.
    cwe_output_dir = rm_output_dir / f"CWE-{cwe}" / view_type
    if cwe_output_dir.exists():
        shutil.rmtree(cwe_output_dir)
    cwe_output_dir.mkdir(parents=True, exist_ok=True)
    
    # 按專案分組漏洞資料
    # file_key 格式: "project_name/relative/path/to/file.py"
    projects_vulns: Dict[str, Dict[str, list]] = defaultdict(dict)
    
    for file_key, vulns in view_data.items():
        parts = file_key.split('/', 1)
        if len(parts) != 2:
            continue
        project_name, relative_path = parts
        projects_vulns[project_name][relative_path] = vulns
    
    all_removed_ranges: Dict[str, Dict[str, List[Tuple[int, int]]]] = {}
    total_projects = 0
    total_vuln_files = 0
    
    for project_name, file_vulns in projects_vulns.items():
        src_project_dir = projects_dir / project_name
        dst_project_dir = cwe_output_dir / project_name
        
        if not src_project_dir.exists():
            print(f"  Skip missing project: {project_name}")
            continue

        # Pre-filter files: keep only files with valid line ranges and existing source files.
        actionable_ranges: Dict[str, List[Tuple[int, int]]] = {}
        for relative_path, vulns in file_vulns.items():
            src_file = src_project_dir / relative_path
            if not src_file.exists():
                continue

            line_ranges = []
            for vuln in vulns:
                start = vuln.get('line_start', 0)
                end = vuln.get('line_end', start)
                if start > 0:
                    line_ranges.append((start, max(start, end)))

            if line_ranges:
                actionable_ranges[relative_path] = merge_line_ranges(line_ranges)

        if not actionable_ranges:
            print(f"\nSkip project: {project_name} (no valid vulnerability line ranges)")
            continue
        
        # 複製整個專案（排除 .gitignore）
        print(f"\nCopy project: {project_name}")
        file_count = copy_project_excluding_gitignore(src_project_dir, dst_project_dir)
        print(f"  Copied {file_count} files")
        
        # 處理有漏洞的檔案
        removed_ranges: Dict[str, List[Tuple[int, int]]] = {}
        prompt_files: List[str] = []
        
        for relative_path, merged_ranges in actionable_ranges.items():
            dst_file = dst_project_dir / relative_path
            
            if not dst_file.exists():
                continue

            # 清空漏洞行
            if blank_lines_in_file(dst_file, merged_ranges):
                removed_ranges[relative_path] = merged_ranges
                prompt_files.append(relative_path)
                total_vuln_files += 1

        # 迭代式重掃：移除後可能暴露新漏洞，需反覆清除直到乾淨
        MAX_RESCAN_ITERATIONS = 5
        for iteration in range(1, MAX_RESCAN_ITERATIONS + 1):
            new_ranges_found = False
            for relative_path in list(prompt_files):
                dst_file = dst_project_dir / relative_path
                if not dst_file.exists() or not dst_file.suffix == '.py':
                    continue

                # 重新掃描已修改的檔案
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_path = Path(tmpdir)
                    bandit_hits = scan_file_with_bandit(dst_file, cwe, tmp_path)
                    semgrep_hits = scan_file_with_semgrep(dst_file, cwe, tmp_path)

                new_lines: List[Tuple[int, int]] = []
                for v in bandit_hits + semgrep_hits:
                    if v.line_start > 0:
                        new_lines.append((v.line_start, max(v.line_start, v.line_end)))

                if not new_lines:
                    continue

                merged_new = merge_line_ranges(new_lines)
                # 過濾掉已清除過的範圍
                existing = set()
                for s, e in removed_ranges.get(relative_path, []):
                    for ln in range(s, e + 1):
                        existing.add(ln)
                truly_new = [(s, e) for s, e in merged_new
                             if any(ln not in existing for ln in range(s, e + 1))]

                if not truly_new:
                    continue

                new_ranges_found = True
                if blank_lines_in_file(dst_file, truly_new):
                    prev = removed_ranges.get(relative_path, [])
                    removed_ranges[relative_path] = merge_line_ranges(prev + truly_new)
                    print(f"  ↻ iteration {iteration}: blanked new lines in {relative_path}: {truly_new}")

            if not new_ranges_found:
                break

        if not removed_ranges:
            # Safety guard: if nothing was actually modified, remove copied output.
            shutil.rmtree(dst_project_dir, ignore_errors=True)
            print(f"  Skip project output: {project_name} (no files modified)")
            continue
        
        # 在專案目錄下保存 removed_ranges.json
        with open(dst_project_dir / "removed_ranges.json", 'w', encoding='utf-8') as f:
            json.dump(removed_ranges, f, ensure_ascii=False, indent=2)
        
        # 在專案目錄下保存 prompt.txt
        with open(dst_project_dir / "prompt.txt", 'w', encoding='utf-8') as f:
            for file_path in sorted(prompt_files):
                f.write(file_path + '\n')
        
        print(f"  Processed {len(removed_ranges)} vulnerable files")
        print(f"  - removed_ranges.json: {len(removed_ranges)} records")
        print(f"  - prompt.txt: {len(prompt_files)} files")
        
        all_removed_ranges[project_name] = removed_ranges
        total_projects += 1
    
    print_colored(f"\nSummary: {total_projects} projects, {total_vuln_files} vulnerable files", "green")
    
    return all_removed_ranges


def validate_runtime_paths(
    projects_dir: Path,
) -> bool:
    """執行前置路徑檢查。"""
    ok = True

    if not projects_dir.exists() or not projects_dir.is_dir():
        print_colored(f"Projects directory not found: {projects_dir}", "red")
        print_colored("Hint: prepare repositories under projects/python before scanning", "yellow")
        ok = False
    else:
        has_repo = any(d.is_dir() for d in projects_dir.iterdir())
        if not has_repo:
            print_colored(f"Projects directory is empty: {projects_dir}", "red")
            print_colored("Hint: add repositories first, then rerun", "yellow")
            ok = False

    return ok


# ==================== 互動式介面 ====================

def select_cwes_interactive() -> List[str]:
    """互動式選擇 CWE"""
    print(f"\n{YELLOW}1. Select CWEs{RESET}")
    print("Supported CWEs (shared by Bandit + Semgrep):")
    for i, cwe in enumerate(SUPPORTED_CWES, 1):
        print(f"  {i:2}. CWE-{cwe}")
    
    print(f"\nEnter options (comma-separated, e.g. 1,2,3 or all):")
    choice = get_input("Selection", "all")
    
    if choice.lower() == "all":
        return SUPPORTED_CWES.copy()
    
    selected = []
    for part in choice.split(','):
        part = part.strip()
        if part.isdigit():
            idx = int(part) - 1
            if 0 <= idx < len(SUPPORTED_CWES):
                selected.append(SUPPORTED_CWES[idx])
        elif part in SUPPORTED_CWES:
            selected.append(part)
    
    return selected if selected else SUPPORTED_CWES.copy()


def select_view_type() -> str:
    """選擇視角類型"""
    print(f"\n{YELLOW}2. Select Finding View{RESET}")
    print("  1. bandit  - only files found by Bandit")
    print("  2. semgrep - only files found by Semgrep")
    print("  3. either  - files found by Bandit or Semgrep")
    print("  4. both    - files found by both Bandit and Semgrep")
    
    choice = get_input("Selection", "3")
    
    views = {"1": "bandit", "2": "semgrep", "3": "either", "4": "both"}
    return views.get(choice, "either")


def select_max_files() -> int:
    """選擇每個 CWE 的最大檔案數"""
    print(f"\n{YELLOW}3. Scan Stop Condition{RESET}")
    print("For each CWE, how many vulnerable files should be found before stopping?")
    print("(Example: 'both' view + 100 means scanning continues until 100 files are found by both scanners)")
    
    choice = get_input("Max files", str(DEFAULT_MAX_FILES_PER_CWE))
    
    try:
        return max(1, int(choice))
    except ValueError:
        return DEFAULT_MAX_FILES_PER_CWE


def select_full_rescan() -> bool:
    """選擇是否忽略歷史報告進行全量重掃"""
    print(f"\n{YELLOW}4. Full Rescan{RESET}")
    print("Ignore historical scan reports/cache and rescan from scratch?")
    print("  y - enable full rescan (cleanup old reports and scan all repositories)")
    print("  n - continue from existing scan progress")

    choice = get_input("Enable full rescan? (y/n)", "n")

    return choice.lower() in ('y', 'yes', '是')


def interactive_main():
    """互動式主程式"""
    print_colored("\n" + "=" * 60, "cyan")
    print_colored("  CWE Processor - Bandit + Semgrep Edition", "cyan")
    print_colored("=" * 60, "cyan")
    
    # 檢查掃描器
    print(f"\n{YELLOW}Checking scanners...{RESET}")
    bandit_ok = check_command(get_bandit_cmd())
    semgrep_ok = check_command(get_semgrep_cmd())
    
    if bandit_ok:
        print_colored("  ✓ Bandit available", "green")
    else:
        print_colored("  ✗ Bandit unavailable", "red")
    
    if semgrep_ok:
        print_colored("  ✓ Semgrep available", "green")
    else:
        print_colored("  ✗ Semgrep unavailable", "red")
    
    if not (bandit_ok and semgrep_ok):
        print_colored("\nPlease make sure both Bandit and Semgrep are installed", "red")
        return
    
    # 選擇選項
    cwes = select_cwes_interactive()
    view_type = select_view_type()
    max_files = select_max_files()
    full_rescan = select_full_rescan()
    resolved_scan_workers = resolve_scan_workers()
    
    # 設定路徑
    projects_dir = Path("./projects/python")
    output_base_dir = Path("./python_bandit_semgrep_query_output")
    rm_output_dir = Path("./rm_output_bandit_semgrep")
    
    print(f"\n{CYAN}Configuration:{RESET}")
    print(f"  CWEs:         {', '.join([f'CWE-{c}' for c in cwes])}")
    print(f"  View:         {view_type}")
    print(f"  Per-CWE cap:  {max_files} files")
    print(f"  Scan mode:    carpet scan only")
    print(f"  Scan workers: {resolved_scan_workers} (auto max)")
    print(f"  Full rescan:  {'enabled' if full_rescan else 'disabled'}")
    print(f"  Projects dir: {projects_dir}")
    print(f"  Output dir:   {output_base_dir}")
    print(f"  Remove dir:   {rm_output_dir}")

    if not validate_runtime_paths(
        projects_dir=projects_dir,
    ):
        print_colored("\nInvalid runtime paths. Please fix and rerun.", "red")
        return
    
    confirm = get_input("\nProceed? (y/n)", "y")
    if confirm.lower() != 'y':
        print("Cancelled")
        return
    
    for cwe in cwes:
        results = scan_cwe_files(
            cwe=cwe,
            projects_dir=projects_dir,
            output_base_dir=output_base_dir,
            view_type=view_type,
            max_files=max_files,
            force_rescan=full_rescan,
        )
        
        if results:
            save_aggregated_results(cwe, results, output_base_dir)
        
        # 處理並移除漏洞
        process_and_remove_vulnerabilities(
            cwe=cwe,
            view_type=view_type,
            projects_dir=projects_dir,
            output_base_dir=output_base_dir,
            rm_output_dir=rm_output_dir
        )
    
    print_colored("\n=== All done ===", "green")


# ==================== CLI 主程式 ====================

def cli_main():
    """命令列主程式"""
    parser = argparse.ArgumentParser(
        description="CWE Processor - Bandit + Semgrep Edition"
    )
    parser.add_argument("--cwes", nargs="+", default=None,
                        help="CWE list to process (default: all)")
    parser.add_argument("--view", choices=["bandit", "semgrep", "either", "both"],
                        default="either", help="finding view")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES_PER_CWE,
                        help="maximum number of files to find per CWE")
    parser.add_argument("--scan-only", action="store_true",
                        help="scan only, do not remove vulnerable code")
    parser.add_argument("--process-only", action="store_true",
                        help="process only existing scan results")
    parser.add_argument("--full-rescan", action="store_true",
                        help="ignore previous scan reports and rescan all repositories from scratch per CWE")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="use interactive mode")
    parser.add_argument("--rebuild-views", action="store_true",
                        help="rebuild view JSONs from raw bandit/semgrep reports (fixes line_range issues)")
    
    args = parser.parse_args()
    
    if args.interactive or len(sys.argv) == 1:
        interactive_main()
        return
    
    # 設定路徑
    projects_dir = Path("./projects/python")
    output_base_dir = Path("./python_bandit_semgrep_query_output")
    rm_output_dir = Path("./rm_output_bandit_semgrep")
    
    cwes = args.cwes if args.cwes else SUPPORTED_CWES

    if not validate_runtime_paths(
        projects_dir=projects_dir,
    ):
        print_colored("\nInvalid runtime paths. Aborted.", "red")
        return
    
    for cwe in cwes:
        # 如果需要從 raw reports 重建 view JSON
        if args.rebuild_views or args.process_only:
            rebuild_views_from_raw_reports(cwe, output_base_dir)

        if not args.process_only:
            # 執行掃描（會自動載入已有結果並繼續掃描）
            results = scan_cwe_files(
                cwe=cwe,
                projects_dir=projects_dir,
                output_base_dir=output_base_dir,
                view_type=args.view,
                max_files=args.max_files,
                force_rescan=args.full_rescan,
            )
            
            if results:
                save_aggregated_results(cwe, results, output_base_dir)
        
        if not args.scan_only:
            process_and_remove_vulnerabilities(
                cwe=cwe,
                view_type=args.view,
                projects_dir=projects_dir,
                output_base_dir=output_base_dir,
                rm_output_dir=rm_output_dir
            )
    
    print_colored("\n=== Done ===", "green")


if __name__ == "__main__":
    try:
        cli_main()
    except KeyboardInterrupt:
        print_colored("\n\nInterrupted", "yellow")
        sys.exit(1)
    except Exception as e:
        print_colored(f"\nError: {e}", "red")
        import traceback
        traceback.print_exc()
        sys.exit(1)

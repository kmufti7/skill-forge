#!/usr/bin/env python3
"""Skill-forge: security scanner with hard blocks and soft scoring.

Scans a skill directory for dangerous patterns defined in policy.json.
Hard blocks cause immediate failure. Soft warnings reduce the safety score.

Usage:
    python scripts/scan.py --skill daily-digest        # scan staged skill
    python scripts/scan.py --path ../todo              # scan any skill dir
    python scripts/scan.py --skill daily-digest --json # JSON output
"""

import argparse
import ast
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    STAGING_DIR, CAPSULES_FILE, SKILLS_DIR,
    load_json, atomic_write_json, load_policy, append_event, ensure_dirs, output,
    find_capsule,
)

# File extensions scanned for dangerous patterns (not just .py)
SCANNABLE_EXTENSIONS = {".py", ".sh", ".ps1", ".bat", ".cmd"}


def _resolve_skill_dir(skill: str | None, path: str | None) -> Path | None:
    """Resolve skill directory from --skill (staging) or --path."""
    if path:
        p = Path(path).resolve()
        return p if p.is_dir() else None
    if skill:
        staged = STAGING_DIR / skill
        if staged.is_dir():
            return staged
        active = SKILLS_DIR / skill
        if active.is_dir():
            return active
    return None


def _check_frontmatter(skill_dir: Path) -> tuple[bool, str]:
    """Check SKILL.md exists and has YAML frontmatter with name + description."""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return False, "SKILL.md not found"
    try:
        text = skill_md.read_text(encoding="utf-8")
    except Exception as e:
        return False, f"Cannot read SKILL.md: {e}"

    if not text.startswith("---"):
        return False, "SKILL.md missing YAML frontmatter (must start with ---)"

    parts = text.split("---", 2)
    if len(parts) < 3:
        return False, "SKILL.md frontmatter not closed (missing second ---)"

    frontmatter = parts[1]
    has_name = any(line.strip().startswith("name:") for line in frontmatter.splitlines())
    has_desc = any(line.strip().startswith("description:") for line in frontmatter.splitlines())
    if not has_name:
        return False, "SKILL.md frontmatter missing 'name' field"
    if not has_desc:
        return False, "SKILL.md frontmatter missing 'description' field"

    return True, "SKILL.md frontmatter valid"


def _check_skill_json(skill_dir: Path) -> tuple[bool, str]:
    """Check skill.json exists and is valid JSON with required fields."""
    skill_json = skill_dir / "skill.json"
    if not skill_json.exists():
        # skill.json is optional for existing skills
        return True, "skill.json not present (optional)"
    data = load_json(skill_json)
    if data is None:
        return False, "skill.json is not valid JSON"
    if not isinstance(data, dict):
        return False, "skill.json root must be an object"
    if "name" not in data:
        return False, "skill.json missing 'name' field"
    return True, "skill.json valid"


def _check_syntax(skill_dir: Path) -> tuple[bool, str, list]:
    """Check all .py files parse without SyntaxError."""
    scripts_dir = skill_dir / "scripts"
    if not scripts_dir.exists():
        return True, "No scripts/ directory", []

    errors = []
    py_files = list(scripts_dir.rglob("*.py"))
    for py_file in py_files:
        try:
            source = py_file.read_text(encoding="utf-8")
            ast.parse(source, filename=str(py_file))
        except SyntaxError as e:
            errors.append({"file": str(py_file.relative_to(skill_dir)), "error": str(e)})

    if errors:
        return False, f"{len(errors)} syntax error(s)", errors
    return True, f"{len(py_files)} .py file(s) parsed OK", []


def _check_line_limits(skill_dir: Path, max_lines: int = 500) -> tuple[bool, str, list]:
    """Check no .py file exceeds max_lines."""
    scripts_dir = skill_dir / "scripts"
    if not scripts_dir.exists():
        return True, "No scripts/ directory", []

    violations = []
    for py_file in scripts_dir.rglob("*.py"):
        try:
            line_count = len(py_file.read_text(encoding="utf-8").splitlines())
            if line_count > max_lines:
                violations.append({"file": str(py_file.relative_to(skill_dir)), "lines": line_count})
        except Exception:
            pass

    if violations:
        return False, f"{len(violations)} file(s) exceed {max_lines} lines", violations
    return True, f"All files within {max_lines}-line limit", []


def _collect_scannable_files(skill_dir: Path) -> list[Path]:
    """Collect all scannable files from the entire skill directory."""
    files = []
    for f in sorted(skill_dir.rglob("*")):
        if f.is_file() and f.suffix.lower() in SCANNABLE_EXTENSIONS:
            files.append(f)
    return files


def run_scan(skill: str | None = None, path: str | None = None) -> dict:
    """Run security scan on a skill directory."""
    ensure_dirs()

    skill_dir = _resolve_skill_dir(skill, path)
    if skill_dir is None:
        return {"error": f"Skill directory not found for skill={skill}, path={path}", "passed": False}

    skill_name = skill or skill_dir.name
    policy = load_policy()

    hard_fails = []
    warnings = []
    total_penalty = 0

    # Collect ALL scannable files (not just scripts/*.py)
    scannable_files = _collect_scannable_files(skill_dir)

    for scan_file in scannable_files:
        try:
            source = scan_file.read_text(encoding="utf-8")
        except Exception:
            continue

        rel_path = str(scan_file.relative_to(skill_dir)).replace("\\", "/")
        lines = source.splitlines()

        # Check hard blocks
        for rule in policy.get("hard_blocks", []):
            pattern = rule["pattern"]

            # "scope": "path" means check the file path, not contents
            if rule.get("scope") == "path":
                if re.search(pattern, rel_path):
                    hard_fails.append({
                        "rule": rule["desc"],
                        "category": rule["category"],
                        "file": rel_path,
                        "line": None,
                        "match": "path match",
                    })
                continue

            # Hard blocks are non-negotiable — no allowlist bypass
            for line_num, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    hard_fails.append({
                        "rule": rule["desc"],
                        "category": rule["category"],
                        "file": rel_path,
                        "line": line_num,
                        "match": line.strip()[:80],
                    })

        # Check soft warnings
        for rule in policy.get("soft_warnings", []):
            pattern = rule["pattern"]
            penalty = rule.get("penalty", 5)
            for line_num, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    warnings.append({
                        "rule": rule["desc"],
                        "file": rel_path,
                        "line": line_num,
                        "penalty": penalty,
                        "match": line.strip()[:80],
                    })
                    total_penalty += penalty

    # Also scan SKILL.md body for hard block patterns
    skill_md = skill_dir / "SKILL.md"
    if skill_md.exists():
        try:
            md_text = skill_md.read_text(encoding="utf-8")
            md_lines = md_text.splitlines()
            in_fence = False
            for line_num, line in enumerate(md_lines, 1):
                stripped = line.strip()
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                for rule in policy.get("hard_blocks", []):
                    if rule.get("scope") == "path":
                        continue
                    pattern = rule["pattern"]
                    if re.search(pattern, line):
                        hard_fails.append({
                            "rule": rule["desc"],
                            "category": rule["category"],
                            "file": "SKILL.md",
                            "line": line_num,
                            "match": line.strip()[:80],
                        })
        except Exception:
            pass

    # Structural checks
    fm_ok, fm_detail = _check_frontmatter(skill_dir)
    sj_ok, sj_detail = _check_skill_json(skill_dir)
    syn_ok, syn_detail, syn_errors = _check_syntax(skill_dir)
    ll_ok, ll_detail, ll_violations = _check_line_limits(skill_dir)

    structural_checks = {
        "skill_md": {"passed": fm_ok, "detail": fm_detail},
        "skill_json": {"passed": sj_ok, "detail": sj_detail},
        "syntax_valid": {"passed": syn_ok, "detail": syn_detail},
        "line_limit": {"passed": ll_ok, "detail": ll_detail},
    }

    # Add structural failures as penalties
    if not fm_ok:
        total_penalty += 20
    if not sj_ok:
        total_penalty += 10
    if not syn_ok:
        total_penalty += 30

    score = max(0, 100 - total_penalty)
    passed = len(hard_fails) == 0 and score >= 50

    result = {
        "skill_name": skill_name,
        "skill_dir": str(skill_dir),
        "passed": passed,
        "score": score,
        "hard_fails": hard_fails,
        "warnings": warnings,
        "structural_checks": structural_checks,
        "files_scanned": len(scannable_files),
    }

    # Only update capsule and log events when scanning a staged skill (not --path mode)
    if skill:
        capsules_data, capsule, cap_idx = find_capsule(skill, status_filter="staged")
        if capsule is not None:
            capsule["scan_result"] = {
                "score": score,
                "hard_fails": hard_fails,
                "warnings": warnings,
            }
            atomic_write_json(CAPSULES_FILE, capsules_data)

        action = "scan_passed" if passed else "scan_failed"
        append_event("scan", action, f"skill:{skill_name}", f"score={score}, hard_fails={len(hard_fails)}, warnings={len(warnings)}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Skill-forge security scanner")
    parser.add_argument("--skill", type=str, help="Skill name in staging directory")
    parser.add_argument("--path", type=str, help="Explicit path to skill directory")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if not args.skill and not args.path:
        parser.error("Provide --skill or --path")

    result = run_scan(skill=args.skill, path=args.path)

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("error"):
            print(f"  Error: {result['error']}")
            sys.exit(1)

        status = "PASSED" if result["passed"] else "FAILED"
        print(f"  Scan: {status}")
        print(f"  Score: {result['score']}/100")
        print(f"  Files scanned: {result['files_scanned']}")

        if result["hard_fails"]:
            print(f"\n  HARD FAILS ({len(result['hard_fails'])}):")
            for hf in result["hard_fails"]:
                loc = f"{hf['file']}:{hf['line']}" if hf['line'] else hf['file']
                print(f"    X {hf['rule']} — {loc}")
                print(f"      {hf['match']}")

        if result["warnings"]:
            print(f"\n  WARNINGS ({len(result['warnings'])}):")
            for w in result["warnings"]:
                print(f"    ! {w['rule']} (-{w['penalty']}) — {w['file']}:{w['line']}")

        print(f"\n  Structural checks:")
        for name, check in result["structural_checks"].items():
            mark = "OK" if check["passed"] else "FAIL"
            print(f"    [{mark}] {name}: {check['detail']}")

    sys.exit(0 if result.get("passed", False) else 1)


if __name__ == "__main__":
    main()

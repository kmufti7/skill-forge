#!/usr/bin/env python3
"""Skill-forge: two-stage review — machine gate + human approval.

Stage 1 (machine gate): validates schema, security scan, syntax.
Stage 2 (human gate): shows summary for approve/reject.

Usage:
    python scripts/review.py --skill daily-digest              # show review summary
    python scripts/review.py --skill daily-digest --approve    # human approves
    python scripts/review.py --skill daily-digest --reject     # human rejects
    python scripts/review.py --skill daily-digest --json       # JSON output
"""

import argparse
import ast
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    STAGING_DIR, CAPSULES_FILE,
    load_json, atomic_write_json, append_event, ensure_dirs, output,
    find_capsule,
)


def _run_machine_gate(skill_name: str, capsule: dict) -> dict:
    """Run machine gate checks. Returns dict with passed status and details."""
    checks = []
    staging_path = STAGING_DIR / skill_name

    # Check staging directory exists
    if not staging_path.is_dir():
        checks.append({"check": "staging_exists", "passed": False, "detail": "Staging directory not found"})
        return {"passed": False, "checks": checks}
    checks.append({"check": "staging_exists", "passed": True, "detail": "OK"})

    # Check SKILL.md has frontmatter
    skill_md = staging_path / "SKILL.md"
    if skill_md.exists():
        text = skill_md.read_text(encoding="utf-8")
        has_fm = text.startswith("---") and text.count("---") >= 2
        checks.append({"check": "frontmatter", "passed": has_fm, "detail": "Valid" if has_fm else "Missing or malformed"})
    else:
        checks.append({"check": "frontmatter", "passed": False, "detail": "SKILL.md not found"})

    # Check skill.json
    sj = staging_path / "skill.json"
    if sj.exists():
        data = load_json(sj)
        valid = isinstance(data, dict) and "name" in data
        checks.append({"check": "skill_json", "passed": valid, "detail": "Valid" if valid else "Invalid"})
    else:
        checks.append({"check": "skill_json", "passed": True, "detail": "Not present (optional)"})

    # Check syntax of all .py files
    scripts_dir = staging_path / "scripts"
    if scripts_dir.exists():
        syntax_ok = True
        for py_file in scripts_dir.rglob("*.py"):
            try:
                ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError as e:
                syntax_ok = False
                checks.append({"check": "syntax", "passed": False, "detail": f"{py_file.name}: {e}"})
        if syntax_ok:
            checks.append({"check": "syntax", "passed": True, "detail": "All .py files valid"})

    # Check scan has been run
    scan_result = capsule.get("scan_result")
    if scan_result is None:
        checks.append({"check": "scan_completed", "passed": False, "detail": "Security scan not yet run. Run: python scripts/scan.py --skill " + skill_name})
    else:
        has_hard_fails = len(scan_result.get("hard_fails", [])) > 0
        checks.append({"check": "scan_completed", "passed": not has_hard_fails, "detail": f"Score: {scan_result.get('score', 0)}, hard fails: {len(scan_result.get('hard_fails', []))}"})

    # Check permissions manifest
    perms = capsule.get("permissions", {})
    has_perms = isinstance(perms, dict) and len(perms) > 0
    checks.append({"check": "permissions_manifest", "passed": has_perms, "detail": "Present" if has_perms else "Missing"})

    all_passed = all(c["passed"] for c in checks)
    return {"passed": all_passed, "checks": checks}


def _get_file_stats(skill_name: str) -> list[dict]:
    """Get file names and line counts for staged skill."""
    staging_path = STAGING_DIR / skill_name
    stats = []
    if not staging_path.is_dir():
        return stats
    for f in sorted(staging_path.rglob("*")):
        if f.is_file():
            rel = str(f.relative_to(staging_path)).replace("\\", "/")
            try:
                lines = len(f.read_text(encoding="utf-8").splitlines())
            except Exception:
                lines = -1
            stats.append({"file": rel, "lines": lines})
    return stats


def _risk_level(capsule: dict) -> str:
    """Determine risk level from scan result and permissions."""
    scan = capsule.get("scan_result", {})
    if not scan:
        return "UNKNOWN"
    score = scan.get("score", 0)
    hard_fails = len(scan.get("hard_fails", []))
    if hard_fails > 0:
        return "HIGH"

    perms = capsule.get("permissions", {})
    has_network = bool(perms.get("network"))
    has_process = bool(perms.get("process"))
    has_secrets = bool(perms.get("secrets"))

    if has_secrets or (has_network and has_process):
        return "HIGH"
    if score < 70 or has_network or has_process:
        return "MEDIUM"
    return "LOW"


def run_review(skill_name: str, approve: bool = False, reject: bool = False) -> dict:
    """Run review for a staged skill."""
    ensure_dirs()

    capsules_data, capsule, cap_idx = find_capsule(skill_name, status_filter="staged")
    if capsule is None:
        return {"error": f"No staged capsule found for skill '{skill_name}'. Generate it first."}

    now = datetime.now(timezone.utc)

    # Run machine gate
    machine_result = _run_machine_gate(skill_name, capsule)
    capsule["review"]["machine_gate"] = "passed" if machine_result["passed"] else "failed"

    if approve:
        if not machine_result["passed"]:
            return {"error": "Cannot approve: machine gate failed. Fix issues first.", "machine_gate": machine_result}
        capsule["review"]["human_gate"] = "approved"
        capsule["review"]["reviewed_at"] = now.isoformat()
        capsules_data["updated_at"] = now.isoformat()
        atomic_write_json(CAPSULES_FILE, capsules_data)
        append_event("review", "human_approved", capsule["id"], f"Skill '{skill_name}' approved")
        return {"skill_name": skill_name, "action": "approved", "capsule_id": capsule["id"]}

    if reject:
        capsule["review"]["human_gate"] = "rejected"
        capsule["review"]["reviewed_at"] = now.isoformat()
        capsule["status"] = "rejected"
        capsules_data["updated_at"] = now.isoformat()
        atomic_write_json(CAPSULES_FILE, capsules_data)
        append_event("review", "human_rejected", capsule["id"], f"Skill '{skill_name}' rejected")
        return {"skill_name": skill_name, "action": "rejected", "capsule_id": capsule["id"]}

    # Save machine gate result
    capsules_data["updated_at"] = now.isoformat()
    atomic_write_json(CAPSULES_FILE, capsules_data)
    append_event("review", "machine_gate_passed" if machine_result["passed"] else "machine_gate_failed",
                 capsule["id"], f"Machine gate: {'passed' if machine_result['passed'] else 'failed'}")

    # Build review summary
    file_stats = _get_file_stats(skill_name)
    risk = _risk_level(capsule)
    scan = capsule.get("scan_result", {})

    return {
        "skill_name": skill_name,
        "description": capsule.get("description", ""),
        "capsule_id": capsule["id"],
        "machine_gate": machine_result,
        "scan_score": scan.get("score", "not run"),
        "scan_warnings": len(scan.get("warnings", [])),
        "scan_hard_fails": len(scan.get("hard_fails", [])),
        "permissions": capsule.get("permissions", {}),
        "risk": risk,
        "files": file_stats,
        "gene_ids": capsule.get("gene_ids", []),
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge review system")
    parser.add_argument("--skill", type=str, required=True, help="Skill name in staging")
    parser.add_argument("--approve", action="store_true", help="Approve the skill")
    parser.add_argument("--reject", action="store_true", help="Reject the skill")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if args.approve and args.reject:
        parser.error("Cannot both --approve and --reject")

    result = run_review(skill_name=args.skill, approve=args.approve, reject=args.reject)

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("error"):
            print(f"  Error: {result['error']}")
            sys.exit(1)

        if result.get("action") == "approved":
            print(f"  APPROVED: {result['skill_name']}")
            print(f"  Next: python scripts/deploy.py --skill {result['skill_name']}")
            sys.exit(0)

        if result.get("action") == "rejected":
            print(f"  REJECTED: {result['skill_name']}")
            sys.exit(0)

        # Show review summary
        print(f"  == REVIEW: {result['skill_name']} ==")
        print(f"  Description: {result['description']}")
        print(f"  Capsule: {result['capsule_id']}")

        mg = result["machine_gate"]
        mg_status = "PASSED" if mg["passed"] else "FAILED"
        print(f"  Machine gate: {mg_status}")
        for check in mg.get("checks", []):
            mark = "OK" if check["passed"] else "FAIL"
            print(f"    [{mark}] {check['check']}: {check['detail']}")

        print(f"  Security score: {result['scan_score']}/100")
        print(f"  Warnings: {result['scan_warnings']}")

        perms = result.get("permissions", {})
        perm_strs = []
        for k, v in perms.items():
            status = "deny" if not v else str(v)
            perm_strs.append(f"{k}={status}")
        print(f"  Permissions: {', '.join(perm_strs)}")

        print(f"  Risk: {result['risk']}")

        print(f"\n  Files:")
        for fs in result.get("files", []):
            print(f"    {fs['file']:30s} ({fs['lines']} lines)")

        print(f"\n  To approve: python scripts/review.py --skill {result['skill_name']} --approve")
        print(f"  To reject:  python scripts/review.py --skill {result['skill_name']} --reject")

    sys.exit(0)


if __name__ == "__main__":
    main()

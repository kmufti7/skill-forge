#!/usr/bin/env python3
"""Skill-forge: promote a reviewed skill from staging to active.

Creates a rollback manifest before promotion so every deployment is reversible.

Usage:
    python scripts/deploy.py --skill daily-digest            # promote to active
    python scripts/deploy.py --skill daily-digest --dry-run  # preview
    python scripts/deploy.py --skill daily-digest --json     # JSON output
"""

import argparse
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    STAGING_DIR, SKILLS_DIR, CAPSULES_FILE, ROLLBACKS_FILE,
    load_json, atomic_write_json, sha256_file, append_event, ensure_dirs, output,
    find_capsule,
)


def _compute_file_hashes(directory: Path) -> dict:
    """Compute SHA256 hashes for all files in a directory."""
    hashes = {}
    for f in sorted(directory.rglob("*")):
        if f.is_file():
            rel = str(f.relative_to(directory)).replace("\\", "/")
            hashes[rel] = sha256_file(f)
    return hashes


def run_deploy(skill_name: str, dry_run: bool = False) -> dict:
    """Deploy a staged skill to active skills directory."""
    ensure_dirs()

    capsules_data, capsule, cap_idx = find_capsule(skill_name, status_filter="staged")
    if capsule is None:
        return {"error": f"No staged capsule found for skill '{skill_name}'"}

    review = capsule.get("review", {})
    if review.get("human_gate") != "approved":
        return {"error": f"Skill '{skill_name}' has not been approved (human_gate={review.get('human_gate')}). Run: python scripts/review.py --skill {skill_name} --approve"}

    # Check staging exists
    staging_path = STAGING_DIR / skill_name
    if not staging_path.is_dir():
        return {"error": f"Staging directory not found: {staging_path}"}

    # Check active doesn't already exist
    active_path = SKILLS_DIR / skill_name
    if active_path.exists():
        return {"error": f"Skill '{skill_name}' already exists in active skills/. Rollback or remove it first."}

    # Compute file hashes from staging
    staged_hashes = _compute_file_hashes(staging_path)
    now = datetime.now(timezone.utc)
    timestamp_compact = now.strftime("%Y%m%dT%H%M%S")

    if dry_run:
        return {
            "skill_name": skill_name,
            "dry_run": True,
            "capsule_id": capsule["id"],
            "staging_path": str(staging_path),
            "deploy_to": str(active_path),
            "files": list(staged_hashes.keys()),
            "would_create_rollback": True,
        }

    # Create rollback backup
    backup_dir = STAGING_DIR / f"_rollback_{skill_name}_{timestamp_compact}"
    shutil.copytree(staging_path, backup_dir)

    # Create rollback manifest entry
    rollbacks_data = load_json(ROLLBACKS_FILE, default={"version": 1, "rollbacks": []})
    rollback_entry = {
        "skill_name": skill_name,
        "capsule_id": capsule["id"],
        "promoted_at": now.isoformat(),
        "files_snapshot": staged_hashes,
        "backup_dir": str(backup_dir),
        "rolled_back": False,
        "rolled_back_at": None,
    }
    rollbacks_data["rollbacks"].append(rollback_entry)
    atomic_write_json(ROLLBACKS_FILE, rollbacks_data)

    # Copy to active skills
    shutil.copytree(staging_path, active_path)

    # Smoke test: verify all files exist and hashes match
    active_hashes = _compute_file_hashes(active_path)
    mismatches = []
    for rel, expected in staged_hashes.items():
        actual = active_hashes.get(rel)
        if actual != expected:
            mismatches.append({"file": rel, "expected": expected, "actual": actual})

    if mismatches:
        # Rollback immediately on failed smoke test
        shutil.rmtree(active_path, ignore_errors=True)
        return {"error": "Smoke test failed — file hash mismatch after copy", "mismatches": mismatches}

    # Update capsule
    capsule["status"] = "promoted"
    capsule["promoted_at"] = now.isoformat()
    capsules_data["updated_at"] = now.isoformat()
    atomic_write_json(CAPSULES_FILE, capsules_data)

    # Log event
    append_event("deploy", "promoted", capsule["id"], f"Deployed '{skill_name}' to {active_path}")

    return {
        "skill_name": skill_name,
        "capsule_id": capsule["id"],
        "deployed_to": str(active_path),
        "files_deployed": list(staged_hashes.keys()),
        "rollback_backup": str(backup_dir),
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge deployment")
    parser.add_argument("--skill", type=str, required=True, help="Skill name to deploy")
    parser.add_argument("--dry-run", action="store_true", help="Preview without deploying")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    result = run_deploy(skill_name=args.skill, dry_run=args.dry_run)

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("error"):
            print(f"  Error: {result['error']}")
            sys.exit(1)

        if result.get("dry_run"):
            print(f"  [DRY RUN] Would deploy '{result['skill_name']}'")
            print(f"  From: {result['staging_path']}")
            print(f"  To:   {result['deploy_to']}")
            print(f"  Files: {', '.join(result['files'])}")
        else:
            print(f"  Deployed '{result['skill_name']}'")
            print(f"  Location: {result['deployed_to']}")
            print(f"  Files: {', '.join(result['files_deployed'])}")
            print(f"  Rollback: python scripts/rollback.py --skill {result['skill_name']}")

    sys.exit(0)


if __name__ == "__main__":
    main()

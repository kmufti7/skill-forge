#!/usr/bin/env python3
"""Skill-forge: rollback a deployed skill (remove from active).

Every promotion is reversible in one command.

Usage:
    python scripts/rollback.py --skill daily-digest            # rollback
    python scripts/rollback.py --skill daily-digest --dry-run  # preview
    python scripts/rollback.py --list                          # list all rollback-able skills
    python scripts/rollback.py --json                          # JSON output
"""

import argparse
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    SKILLS_DIR, CAPSULES_FILE, ROLLBACKS_FILE,
    load_json, atomic_write_json, sha256_file, append_event, ensure_dirs, output,
)


def _compute_file_hashes(directory: Path) -> dict:
    """Compute SHA256 hashes for all files in a directory."""
    hashes = {}
    for f in sorted(directory.rglob("*")):
        if f.is_file():
            rel = str(f.relative_to(directory)).replace("\\", "/")
            hashes[rel] = sha256_file(f)
    return hashes


def run_list() -> dict:
    """List all rollback entries."""
    ensure_dirs()
    data = load_json(ROLLBACKS_FILE, default={"version": 1, "rollbacks": []})
    entries = []
    for rb in data.get("rollbacks", []):
        entries.append({
            "skill_name": rb["skill_name"],
            "capsule_id": rb["capsule_id"],
            "promoted_at": rb["promoted_at"],
            "rolled_back": rb["rolled_back"],
            "rolled_back_at": rb.get("rolled_back_at"),
        })
    return {"rollbacks": entries, "total": len(entries)}


def run_rollback(skill_name: str, dry_run: bool = False, restore: bool = False) -> dict:
    """Rollback a deployed skill. With restore=True, also copy backup back to active."""
    ensure_dirs()

    rollbacks_data = load_json(ROLLBACKS_FILE, default={"version": 1, "rollbacks": []})

    # Find the most recent non-rolled-back entry for this skill
    entry = None
    entry_idx = None
    for i, rb in enumerate(rollbacks_data.get("rollbacks", [])):
        if rb["skill_name"] == skill_name and not rb["rolled_back"]:
            entry = rb
            entry_idx = i

    if entry is None:
        return {"error": f"No rollback entry found for skill '{skill_name}' (or already rolled back)"}

    active_path = SKILLS_DIR / skill_name
    if not active_path.exists():
        return {"error": f"Skill '{skill_name}' not found in active skills/ — nothing to rollback"}

    # Check for manual modifications
    current_hashes = _compute_file_hashes(active_path)
    snapshot_hashes = entry.get("files_snapshot", {})
    modified_files = []
    for rel, expected in snapshot_hashes.items():
        actual = current_hashes.get(rel)
        if actual != expected:
            modified_files.append(rel)
    # Files added after deployment
    for rel in current_hashes:
        if rel not in snapshot_hashes:
            modified_files.append(f"{rel} (added after deployment)")

    # Check backup_dir exists if restore requested
    backup_dir = Path(entry.get("backup_dir", ""))
    if restore and not backup_dir.is_dir():
        return {"error": f"Backup directory not found: {backup_dir}. Cannot restore."}

    now = datetime.now(timezone.utc)

    if dry_run:
        result = {
            "skill_name": skill_name,
            "dry_run": True,
            "would_remove": str(active_path),
            "modified_since_deploy": modified_files,
            "warning": "Files were modified since deployment" if modified_files else None,
        }
        if restore:
            result["would_restore_from"] = str(backup_dir)
        return result

    # Remove from active
    shutil.rmtree(active_path)

    # Restore from backup if requested
    restored_from = None
    if restore and backup_dir.is_dir():
        shutil.copytree(backup_dir, active_path)
        restored_from = str(backup_dir)

    # Update rollback entry
    entry["rolled_back"] = True
    entry["rolled_back_at"] = now.isoformat()
    atomic_write_json(ROLLBACKS_FILE, rollbacks_data)

    # Update capsule status
    capsules_data = load_json(CAPSULES_FILE, default={"version": 1, "updated_at": "", "capsules": []})
    for cap in capsules_data.get("capsules", []):
        if cap.get("id") == entry["capsule_id"]:
            cap["status"] = "rolled-back"
            cap["rolled_back_at"] = now.isoformat()
            capsules_data["updated_at"] = now.isoformat()
            atomic_write_json(CAPSULES_FILE, capsules_data)
            break

    # Log event
    detail = f"Rolled back '{skill_name}'"
    if restored_from:
        detail += f" and restored from {restored_from}"
    append_event("rollback", "rolled_back", entry["capsule_id"], detail)

    result = {
        "skill_name": skill_name,
        "removed_from": str(active_path),
        "rolled_back": True,
        "modified_since_deploy": modified_files,
    }
    if restored_from:
        result["restored_from"] = restored_from
    return result


def main():
    parser = argparse.ArgumentParser(description="Skill-forge rollback")
    parser.add_argument("--skill", type=str, help="Skill name to roll back")
    parser.add_argument("--list", action="store_true", help="List all rollback entries")
    parser.add_argument("--restore", action="store_true", help="Restore from backup after rollback")
    parser.add_argument("--dry-run", action="store_true", help="Preview without rolling back")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if not args.skill and not args.list:
        parser.error("Provide --skill or --list")

    if args.list:
        result = run_list()
    else:
        result = run_rollback(skill_name=args.skill, dry_run=args.dry_run, restore=args.restore)

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("error"):
            print(f"  Error: {result['error']}")
            sys.exit(1)

        if args.list:
            entries = result.get("rollbacks", [])
            if not entries:
                print("  No rollback entries.")
            else:
                print(f"  {result['total']} rollback entry/entries:\n")
                for e in entries:
                    status = "ROLLED BACK" if e["rolled_back"] else "ACTIVE"
                    print(f"    {e['skill_name']:25s} [{status}] promoted {e['promoted_at']}")
        elif result.get("dry_run"):
            print(f"  [DRY RUN] Would remove: {result['would_remove']}")
            if result.get("would_restore_from"):
                print(f"  Would restore from: {result['would_restore_from']}")
            if result.get("modified_since_deploy"):
                print(f"  WARNING: {len(result['modified_since_deploy'])} file(s) modified since deployment:")
                for f in result["modified_since_deploy"]:
                    print(f"    - {f}")
        else:
            print(f"  Rolled back '{result['skill_name']}'")
            print(f"  Removed from: {result['removed_from']}")
            if result.get("restored_from"):
                print(f"  Restored from: {result['restored_from']}")
            if result.get("modified_since_deploy"):
                print(f"  Note: {len(result['modified_since_deploy'])} file(s) had been modified since deployment")

    sys.exit(0)


if __name__ == "__main__":
    main()

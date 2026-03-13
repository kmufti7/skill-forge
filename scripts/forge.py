#!/usr/bin/env python3
"""Skill-forge: orchestrator — runs full or partial pipeline.

Usage:
    python scripts/forge.py --observe                         # observe only
    python scripts/forge.py --observe --crystallize            # observe + crystallize
    python scripts/forge.py --full --name X --description "Y"  # full pipeline (stops before deploy)
    python scripts/forge.py --status                          # show pipeline state
    python scripts/forge.py --json                            # JSON output
    python scripts/forge.py --dry-run                         # dry-run all stages
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    GENES_FILE, CAPSULES_FILE, EVENTS_FILE, ROLLBACKS_FILE,
    load_json, ensure_dirs, output,
)
from scripts.observe import run_observe
from scripts.crystallize import run_crystallize
from scripts.generate import run_generate
from scripts.scan import run_scan
from scripts.review import run_review


def _verify_event_chain() -> dict:
    """Verify SHA256 chain integrity of events.jsonl."""
    if not EVENTS_FILE.exists():
        return {"valid": True, "events": 0, "detail": "No events file"}

    prev_checksum = "GENESIS"
    line_num = 0
    errors = []

    with open(EVENTS_FILE, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            line_num += 1
            try:
                evt = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                errors.append({"line": line_num, "error": "Invalid JSON"})
                continue

            # Check prev_checksum matches
            if evt.get("prev_checksum") != prev_checksum:
                errors.append({
                    "line": line_num,
                    "error": f"Chain break: expected prev_checksum={prev_checksum[:16]}..., got={evt.get('prev_checksum', 'missing')[:16]}...",
                })

            # Verify self-checksum
            stored_checksum = evt.pop("checksum", None)
            record_str = json.dumps(evt, sort_keys=True, ensure_ascii=False)
            computed = hashlib.sha256(record_str.encode("utf-8")).hexdigest()
            if stored_checksum is None:
                errors.append({
                    "line": line_num,
                    "error": "Missing checksum field",
                })
            elif stored_checksum != computed:
                errors.append({
                    "line": line_num,
                    "error": f"Checksum mismatch: stored={stored_checksum[:16]}..., computed={computed[:16]}...",
                })

            # This line's raw bytes become the prev_checksum for next line
            prev_checksum = hashlib.sha256(line.encode("utf-8")).hexdigest()

    return {
        "valid": len(errors) == 0,
        "events": line_num,
        "errors": errors[:10],  # Cap at 10 errors
    }


def run_status() -> dict:
    """Show pipeline status: genes, capsules, events, chain integrity."""
    ensure_dirs()

    genes_data = load_json(GENES_FILE, default={"genes": []})
    capsules_data = load_json(CAPSULES_FILE, default={"capsules": []})
    rollbacks_data = load_json(ROLLBACKS_FILE, default={"rollbacks": []})

    genes = genes_data.get("genes", [])
    capsules = capsules_data.get("capsules", [])
    rollbacks = rollbacks_data.get("rollbacks", [])

    # Capsule status breakdown
    status_counts = {}
    for cap in capsules:
        s = cap.get("status", "unknown")
        status_counts[s] = status_counts.get(s, 0) + 1

    # Gene confidence breakdown
    confidence_counts = {}
    for gene in genes:
        c = gene.get("confidence", "unknown")
        confidence_counts[c] = confidence_counts.get(c, 0) + 1

    # Event chain
    chain = _verify_event_chain()

    return {
        "genes_total": len(genes),
        "genes_by_confidence": confidence_counts,
        "capsules_total": len(capsules),
        "capsules_by_status": status_counts,
        "rollbacks_total": len(rollbacks),
        "rollbacks_active": sum(1 for r in rollbacks if not r.get("rolled_back")),
        "events_total": chain["events"],
        "event_chain_valid": chain["valid"],
        "event_chain_errors": len(chain.get("errors", [])),
    }


def run_full_pipeline(
    name: str,
    description: str,
    gene_ids: list[str] | None = None,
    days: int = 7,
    min_occurrences: int = 3,
    dry_run: bool = False,
) -> dict:
    """Run full pipeline: observe → crystallize → generate → scan → review."""
    steps = []
    now = datetime.now(timezone.utc)

    # Step 1: Observe
    observe_result = run_observe(days=days, min_occurrences=min_occurrences, dry_run=dry_run)
    steps.append({"step": "observe", "result": observe_result})

    # Step 2: Crystallize
    crystallize_result = run_crystallize(dry_run=dry_run)
    steps.append({"step": "crystallize", "result": crystallize_result})

    # Step 3: Generate
    generate_result = run_generate(
        name=name,
        description=description,
        gene_ids=gene_ids,
        dry_run=dry_run,
    )
    steps.append({"step": "generate", "result": generate_result})

    if generate_result.get("error"):
        return {
            "mode": "full",
            "completed": False,
            "failed_at": "generate",
            "error": generate_result["error"],
            "steps": steps,
            "timestamp": now.isoformat(),
        }

    # Step 4: Scan (skip if dry-run since no files were written)
    if dry_run:
        steps.append({"step": "scan", "skipped": True, "reason": "dry-run: no staged files to scan"})
        steps.append({"step": "review", "skipped": True, "reason": "dry-run: no staged files to review"})
    else:
        scan_result = run_scan(skill=name)
        steps.append({"step": "scan", "result": scan_result})

        if not scan_result.get("passed", False):
            return {
                "mode": "full",
                "completed": False,
                "failed_at": "scan",
                "error": f"Security scan failed (score={scan_result.get('score')}, hard_fails={len(scan_result.get('hard_fails', []))})",
                "steps": steps,
                "timestamp": now.isoformat(),
            }

        # Step 5: Review (machine gate + summary — stops here for human approval)
        review_result = run_review(skill_name=name)
        steps.append({"step": "review", "result": review_result})

        if review_result.get("error"):
            return {
                "mode": "full",
                "completed": False,
                "failed_at": "review",
                "error": review_result["error"],
                "steps": steps,
                "timestamp": now.isoformat(),
            }

    return {
        "mode": "full",
        "completed": True,
        "skill_name": name,
        "steps": steps,
        "timestamp": now.isoformat(),
        "dry_run": dry_run,
        "next": f"python scripts/review.py --skill {name} --approve" if not dry_run else "Re-run without --dry-run",
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge orchestrator")
    parser.add_argument("--observe", action="store_true", help="Run observe stage")
    parser.add_argument("--crystallize", action="store_true", help="Run crystallize stage")
    parser.add_argument("--full", action="store_true", help="Run full pipeline (observe→crystallize→generate→scan→review)")
    parser.add_argument("--status", action="store_true", help="Show pipeline status")
    parser.add_argument("--name", type=str, help="Skill name for generation")
    parser.add_argument("--description", type=str, help="Skill description")
    parser.add_argument("--genes", type=str, default="", help="Comma-separated gene IDs")
    parser.add_argument("--days", type=int, default=7, help="Days of logs to scan (default: 7)")
    parser.add_argument("--min-occurrences", type=int, default=3, help="Min pattern occurrences (default: 3)")
    parser.add_argument("--dry-run", action="store_true", help="Dry-run all stages")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if args.status:
        result = run_status()
        if args.json:
            output(result, as_json=True)
        else:
            print(f"  == Skill-Forge Pipeline Status ==\n")
            print(f"  Genes: {result['genes_total']}")
            if result["genes_by_confidence"]:
                for conf, count in result["genes_by_confidence"].items():
                    print(f"    {conf}: {count}")
            print(f"  Capsules: {result['capsules_total']}")
            if result["capsules_by_status"]:
                for status, count in result["capsules_by_status"].items():
                    print(f"    {status}: {count}")
            print(f"  Rollbacks: {result['rollbacks_total']} ({result['rollbacks_active']} active)")
            print(f"  Events: {result['events_total']}")
            chain_status = "VALID" if result["event_chain_valid"] else f"BROKEN ({result['event_chain_errors']} errors)"
            print(f"  Event chain: {chain_status}")
        sys.exit(0)

    if args.full:
        if not args.name or not args.description:
            parser.error("--full requires --name and --description")

        gene_ids = [g.strip() for g in args.genes.split(",") if g.strip()] if args.genes else []
        result = run_full_pipeline(
            name=args.name,
            description=args.description,
            gene_ids=gene_ids,
            days=args.days,
            min_occurrences=args.min_occurrences,
            dry_run=args.dry_run,
        )

        if args.json:
            output(result, as_json=True)
        else:
            if result["completed"]:
                print(f"  Pipeline completed for '{result['skill_name']}'")
                for step in result["steps"]:
                    if step.get("skipped"):
                        print(f"    [{step['step']}] SKIPPED: {step['reason']}")
                    else:
                        print(f"    [{step['step']}] OK")
                if result.get("next"):
                    print(f"\n  Next: {result['next']}")
            else:
                print(f"  Pipeline FAILED at '{result['failed_at']}'")
                print(f"  Error: {result['error']}")
        sys.exit(0 if result["completed"] else 1)

    # Partial pipeline modes
    steps = []

    if args.observe:
        result = run_observe(days=args.days, min_occurrences=args.min_occurrences, dry_run=args.dry_run)
        steps.append({"step": "observe", "result": result})
        if not args.json:
            print(f"  [observe] Sessions: {result['sessions_scanned']}, Patterns: {result['patterns_found']}")

    if args.crystallize:
        result = run_crystallize(dry_run=args.dry_run)
        steps.append({"step": "crystallize", "result": result})
        if not args.json:
            print(f"  [crystallize] Created: {result['genes_created']}, Updated: {result['genes_updated']}, Total: {result['genes_total']}")

    if not steps:
        parser.error("Provide --observe, --crystallize, --full, or --status")

    if args.json:
        output({"steps": steps})

    sys.exit(0)


if __name__ == "__main__":
    main()

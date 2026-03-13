#!/usr/bin/env python3
"""Skill-forge: crystallize observations into reusable genes.

Reads observations from events.jsonl and creates gene records in genes.json
when patterns meet the crystallization threshold.

Usage:
    python scripts/crystallize.py                              # crystallize from all observations
    python scripts/crystallize.py --observation-id obs-abc123  # crystallize specific observation
    python scripts/crystallize.py --threshold 5                # require 5+ occurrences
    python scripts/crystallize.py --dry-run                    # preview without saving
    python scripts/crystallize.py --json                       # JSON output
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    EVENTS_FILE, GENES_FILE,
    load_json, atomic_write_json, sha256_str, generate_id,
    append_event, ensure_dirs, output,
)

# Gene categories inferred from pattern keywords
CATEGORY_KEYWORDS = {
    "io": ["file", "read", "write", "save", "load", "open", "path", "directory", "folder"],
    "transform": ["convert", "parse", "format", "transform", "extract", "process", "clean"],
    "monitor": ["watch", "check", "monitor", "alert", "notify", "track", "status", "health"],
    "search": ["search", "find", "look", "query", "filter", "list", "browse", "scan"],
    "format": ["summarize", "report", "digest", "brief", "email", "message", "send", "tell"],
}


def _infer_category(pattern_summary: str) -> str:
    """Infer gene category from pattern summary keywords."""
    summary_lower = pattern_summary.lower()
    scores = {}
    for category, keywords in CATEGORY_KEYWORDS.items():
        score = sum(1 for kw in keywords if kw in summary_lower)
        if score > 0:
            scores[category] = score

    if scores:
        return max(scores, key=scores.get)
    return "transform"  # default


def _make_gene_signature(name: str, pattern: str) -> str:
    """Create a dedup signature from gene name + pattern."""
    raw = f"gene:{name}:{pattern}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _confidence_tag(use_count: int, success_rate: float) -> str:
    """Determine confidence tag from use count and success rate."""
    if use_count < 5 or success_rate < 0.50:
        return "low"
    if success_rate < 0.75:
        return "medium"
    return "high"


def _load_observations(observation_id: str | None = None) -> list[dict]:
    """Load pattern_detected events from events.jsonl."""
    observations = []
    if not EVENTS_FILE.exists():
        return observations

    with open(EVENTS_FILE, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue

            if evt.get("stage") != "observe" or evt.get("action") != "pattern_detected":
                continue

            if observation_id and evt.get("subject_id") != observation_id:
                continue

            observations.append(evt)

    return observations


def run_crystallize(
    observation_id: str | None = None,
    threshold: int = 5,
    dry_run: bool = False,
) -> dict:
    """Crystallize observations into genes."""
    ensure_dirs()

    observations = _load_observations(observation_id)
    if not observations:
        return {
            "genes_created": 0,
            "genes_updated": 0,
            "genes_total": 0,
            "note": "No observations found. Run observe.py first.",
        }

    # Load existing genes
    genes_data = load_json(GENES_FILE, default={"version": 1, "updated_at": "", "genes": [], "crystallized_event_ids": []})
    genes_by_sig = {}
    for gene in genes_data.get("genes", []):
        sig = gene.get("sha256", "")
        if sig:
            genes_by_sig[sig] = gene

    # Track already-processed observation event IDs to prevent count inflation
    crystallized_ids = set(genes_data.get("crystallized_event_ids", []))

    now = datetime.now(timezone.utc)
    created = 0
    updated = 0

    for obs in observations:
        # Skip observations already processed in a previous run
        obs_evt_id = obs.get("id", "")
        if obs_evt_id in crystallized_ids:
            continue
        detail = obs.get("detail", "")
        subject_id = obs.get("subject_id", "")

        # Parse occurrence count from detail string
        # Format: "user asks about: X Y Z (N occurrences)"
        occurrence_count = 0
        if "(" in detail and "occurrences)" in detail:
            try:
                count_str = detail.split("(")[-1].split(" ")[0]
                occurrence_count = int(count_str)
            except (ValueError, IndexError):
                occurrence_count = 1

        if occurrence_count < threshold:
            continue

        # Extract pattern summary from detail
        pattern_summary = detail.split(" (")[0] if " (" in detail else detail
        category = _infer_category(pattern_summary)

        # Generate gene name from pattern
        gene_name = pattern_summary.replace("user asks about: ", "").strip()
        gene_name = "-".join(gene_name.split()[:4])  # First 4 words as name
        if not gene_name:
            gene_name = f"pattern-{subject_id[-6:]}"

        # Compute signature for dedup
        sig = _make_gene_signature(gene_name, pattern_summary)

        if sig in genes_by_sig:
            # Update existing gene
            gene = genes_by_sig[sig]
            gene["use_count"] = gene.get("use_count", 0) + occurrence_count
            gene["success_count"] = gene.get("success_count", 0) + int(occurrence_count * 0.8)
            gene["success_rate"] = gene["success_count"] / gene["use_count"] if gene["use_count"] > 0 else 0
            gene["confidence"] = _confidence_tag(gene["use_count"], gene["success_rate"])
            gene["updated_at"] = now.isoformat()
            gene["source_traces"].append(subject_id)
            updated += 1
        else:
            # Create new gene
            gene = {
                "id": generate_id("gene"),
                "name": gene_name,
                "description": pattern_summary,
                "category": category,
                "pattern": gene_name,
                "parameters": [],
                "template_fragment": "pass  # TODO: implement",
                "source_traces": [subject_id],
                "parent_ids": [],
                "sha256": sig,
                "use_count": occurrence_count,
                "success_count": int(occurrence_count * 0.8),
                "success_rate": 0.8,
                "confidence": _confidence_tag(occurrence_count, 0.8),
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
            }
            genes_by_sig[sig] = gene
            created += 1

        # Mark this observation as processed
        if obs_evt_id:
            crystallized_ids.add(obs_evt_id)

    # Save (unless dry-run)
    all_genes = list(genes_by_sig.values())
    if not dry_run:
        genes_data["genes"] = all_genes
        genes_data["crystallized_event_ids"] = sorted(crystallized_ids)
        genes_data["updated_at"] = now.isoformat()
        atomic_write_json(GENES_FILE, genes_data)

        # Log events
        if created > 0:
            append_event("crystallize", "gene_created", "", f"{created} new gene(s) crystallized")
        if updated > 0:
            append_event("crystallize", "gene_updated", "", f"{updated} gene(s) updated")

    return {
        "genes_created": created,
        "genes_updated": updated,
        "genes_total": len(all_genes),
        "observations_processed": len(observations),
        "threshold": threshold,
        "dry_run": dry_run,
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge crystallization")
    parser.add_argument("--observation-id", type=str, help="Crystallize specific observation")
    parser.add_argument("--threshold", type=int, default=5, help="Min occurrences to crystallize (default: 5)")
    parser.add_argument("--dry-run", action="store_true", help="Preview without saving")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    result = run_crystallize(
        observation_id=args.observation_id,
        threshold=args.threshold,
        dry_run=args.dry_run,
    )

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("note"):
            print(f"  {result['note']}")
        else:
            print(f"  Observations processed: {result['observations_processed']}")
            print(f"  Genes created: {result['genes_created']}")
            print(f"  Genes updated: {result['genes_updated']}")
            print(f"  Genes total: {result['genes_total']}")
            if result["dry_run"]:
                print(f"  (dry-run: nothing saved)")

    sys.exit(0)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Skill-forge: detect repeated user request patterns from session logs.

Reads session JSONL files and groups similar user messages by token overlap.
Patterns that repeat >= min_occurrences times are reported as observations.

Usage:
    python scripts/observe.py                     # analyze last 7 days
    python scripts/observe.py --days 14           # last 14 days
    python scripts/observe.py --min-occurrences 5 # require 5+ occurrences
    python scripts/observe.py --json              # JSON output
    python scripts/observe.py --dry-run           # detect without logging events
"""

import argparse
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    iter_session_messages, sha256_str, generate_id,
    append_event, ensure_dirs, output,
)

# Minimum message length to consider (skip very short messages)
MIN_MESSAGE_LENGTH = 10

# Stop words to ignore during tokenization
STOP_WORDS = frozenset({
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "shall",
    "should", "may", "might", "must", "can", "could", "i", "me", "my",
    "you", "your", "he", "she", "it", "we", "they", "this", "that",
    "to", "of", "in", "for", "on", "with", "at", "by", "from", "and",
    "or", "not", "no", "but", "if", "so", "as", "up", "out", "about",
    "into", "just", "also", "then", "than", "very", "too", "please",
    "ok", "okay", "yes", "yeah", "hi", "hello", "hey", "thanks",
})


def _strip_telegram_metadata(text: str) -> str:
    """Strip Telegram metadata prefix from message text.

    Telegram messages often arrive as:
        Conversation info (untrusted metadata):
        {"message_id": ...}

        Sender (untrusted metadata):
        {"label": ...}

        actual message here

    We want just the actual message.
    """
    # Split on double newlines and take the last non-empty block
    blocks = text.split("\n\n")
    # Filter out blocks that look like metadata
    non_meta_blocks = []
    for block in blocks:
        block = block.strip()
        if not block:
            continue
        # Skip blocks that are JSON objects or metadata headers
        if block.startswith("{") and block.endswith("}"):
            continue
        if block.endswith("(untrusted metadata):"):
            continue
        if block.startswith("Conversation info") or block.startswith("Sender"):
            continue
        non_meta_blocks.append(block)

    return non_meta_blocks[-1] if non_meta_blocks else text.strip()


def _tokenize(text: str) -> set[str]:
    """Normalize and tokenize a message into a set of meaningful words."""
    text = text.lower()
    # Remove punctuation and collapse whitespace
    text = re.sub(r"[^\w\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    words = text.split()
    # Remove stop words and very short words
    return {w for w in words if w not in STOP_WORDS and len(w) > 2}


def _token_overlap(tokens_a: set[str], tokens_b: set[str]) -> float:
    """Compute overlap ratio between two token sets."""
    if not tokens_a or not tokens_b:
        return 0.0
    intersection = tokens_a & tokens_b
    smaller = min(len(tokens_a), len(tokens_b))
    return len(intersection) / smaller if smaller > 0 else 0.0


def _group_messages(messages: list[dict], overlap_threshold: float = 0.6) -> list[list[dict]]:
    """Group messages by token overlap similarity."""
    groups: list[list[dict]] = []
    group_tokens: list[set[str]] = []

    for msg in messages:
        tokens = msg["_tokens"]
        if not tokens:
            continue

        # Find best matching group
        best_group = -1
        best_overlap = 0.0
        for i, gt in enumerate(group_tokens):
            overlap = _token_overlap(tokens, gt)
            if overlap > best_overlap:
                best_overlap = overlap
                best_group = i

        if best_overlap >= overlap_threshold and best_group >= 0:
            groups[best_group].append(msg)
            # Update group tokens with union (expand the group's vocabulary)
            group_tokens[best_group] |= tokens
        else:
            groups.append([msg])
            group_tokens.append(set(tokens))

    return groups


def run_observe(days: int = 7, min_occurrences: int = 3, dry_run: bool = False) -> dict:
    """Observe user patterns from session logs."""
    ensure_dirs()

    # Collect messages
    messages = []
    sessions_seen = set()
    for msg in iter_session_messages(days=days):
        text = _strip_telegram_metadata(msg["text"])
        if len(text) < MIN_MESSAGE_LENGTH:
            continue

        tokens = _tokenize(text)
        if len(tokens) < 2:
            continue

        messages.append({
            "text": text[:200],  # Cap for storage
            "timestamp": msg["timestamp"],
            "session_id": msg["session_id"],
            "_tokens": tokens,
        })
        sessions_seen.add(msg["session_id"])

    # Group by similarity
    groups = _group_messages(messages)

    # Filter by min occurrences
    observations = []
    for group in groups:
        if len(group) < min_occurrences:
            continue

        # Build observation
        representative = [m["text"] for m in group[:5]]  # Keep up to 5 examples
        timestamps = [m["timestamp"] for m in group]

        # Summarize the pattern from common tokens
        all_tokens = set()
        for m in group:
            all_tokens |= m["_tokens"]
        # Find tokens that appear in most messages of the group
        token_counts = defaultdict(int)
        for m in group:
            for t in m["_tokens"]:
                token_counts[t] += 1
        common_tokens = sorted(
            [t for t, c in token_counts.items() if c >= len(group) * 0.5],
            key=lambda t: token_counts[t],
            reverse=True,
        )[:8]
        pattern_summary = "user asks about: " + " ".join(common_tokens) if common_tokens else "repeated pattern"

        obs_id = generate_id("obs")
        obs_hash = sha256_str(pattern_summary + "|".join(representative))

        observation = {
            "id": obs_id,
            "pattern_summary": pattern_summary,
            "representative_messages": representative,
            "occurrence_count": len(group),
            "first_seen": min(timestamps, default=""),
            "last_seen": max(timestamps, default=""),
            "sha256": obs_hash,
        }
        observations.append(observation)

    # Log events (unless dry-run)
    if not dry_run:
        for obs in observations:
            append_event("observe", "pattern_detected", obs["id"],
                         f"{obs['pattern_summary']} ({obs['occurrence_count']} occurrences)")

    return {
        "observations": observations,
        "sessions_scanned": len(sessions_seen),
        "messages_analyzed": len(messages),
        "patterns_found": len(observations),
        "dry_run": dry_run,
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge pattern observer")
    parser.add_argument("--days", type=int, default=7, help="Days of session logs to scan (default: 7)")
    parser.add_argument("--min-occurrences", type=int, default=3, help="Min pattern occurrences (default: 3)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--dry-run", action="store_true", help="Detect without logging events")
    args = parser.parse_args()

    result = run_observe(days=args.days, min_occurrences=args.min_occurrences, dry_run=args.dry_run)

    if args.json:
        output(result, as_json=True)
    else:
        print(f"  Sessions scanned: {result['sessions_scanned']}")
        print(f"  Messages analyzed: {result['messages_analyzed']}")
        print(f"  Patterns found: {result['patterns_found']}")
        if result["dry_run"]:
            print(f"  (dry-run: no events logged)")

        if result["observations"]:
            print()
            for i, obs in enumerate(result["observations"], 1):
                print(f"  {i}. {obs['pattern_summary']} ({obs['occurrence_count']}x)")
                for msg in obs["representative_messages"][:3]:
                    print(f"     > {msg[:80]}")
                print()

    sys.exit(0)


if __name__ == "__main__":
    main()

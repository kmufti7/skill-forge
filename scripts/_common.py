#!/usr/bin/env python3
"""Shared utilities for the skill-forge skill."""

import hashlib
import io
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# UTF-8 stdio (Windows fix)
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    for stream_name in ("stdout", "stderr", "stdin"):
        stream = getattr(sys, stream_name)
        if hasattr(stream, "buffer"):
            setattr(
                sys,
                stream_name,
                io.TextIOWrapper(stream.buffer, encoding="utf-8", errors="replace"),
            )

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
HOME = Path.home()
OPENCLAW_DIR = HOME / ".openclaw"
WORKSPACE_DIR = OPENCLAW_DIR / "workspace"
SKILLS_DIR = WORKSPACE_DIR / "skills"
SKILL_DIR = SKILLS_DIR / "skill-forge"
MEMORY_DIR = WORKSPACE_DIR / "memory" / "skill-forge"
STAGING_DIR = MEMORY_DIR / "staging"
SESSIONS_DIR = OPENCLAW_DIR / "agents" / "main" / "sessions"
TEMPLATES_DIR = SKILL_DIR / "templates"

# Data files
GENES_FILE = MEMORY_DIR / "genes.json"
CAPSULES_FILE = MEMORY_DIR / "capsules.json"
EVENTS_FILE = MEMORY_DIR / "events.jsonl"
ROLLBACKS_FILE = MEMORY_DIR / "rollbacks.json"
POLICY_FILE = MEMORY_DIR / "policy.json"

# Gateway logs
_TEMP_OPENCLAW = Path(os.environ.get("TEMP", tempfile.gettempdir())) / "openclaw"
LOG_DIR = _TEMP_OPENCLAW


# ---------------------------------------------------------------------------
# Directory setup
# ---------------------------------------------------------------------------
def ensure_dirs():
    """Create memory and staging directories if they don't exist."""
    MEMORY_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# SHA256 helpers
# ---------------------------------------------------------------------------
def sha256_str(s: str) -> str:
    """Return SHA256 hex digest of a string."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    """Return SHA256 hex digest of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_id(prefix: str) -> str:
    """Generate a unique ID like 'gene-a1b2c3d4e5f6'."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------
def load_json(path: Path, default=None):
    """Load JSON from *path*, returning *default* on any failure."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def atomic_write_json(path: Path, data, indent: int = 2):
    """Write *data* as JSON to *path* atomically (write .tmp then os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data, indent=indent, ensure_ascii=False), encoding="utf-8")
        os.replace(str(tmp), str(path))
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise


# ---------------------------------------------------------------------------
# Event logging (append-only with SHA256 chain)
# ---------------------------------------------------------------------------
def append_event(stage: str, action: str, subject_id: str, detail: str):
    """Append a checksummed event to events.jsonl."""
    ensure_dirs()
    now = datetime.now(timezone.utc).isoformat()
    evt_id = generate_id("evt")

    # Compute prev_checksum from last line of events file
    prev_checksum = "GENESIS"
    if EVENTS_FILE.exists():
        try:
            with open(EVENTS_FILE, "rb") as f:
                # Read last non-empty line
                f.seek(0, 2)
                pos = f.tell()
                if pos > 0:
                    # Scan backwards for last newline
                    lines = []
                    while pos > 0:
                        pos = max(0, pos - 4096)
                        f.seek(pos)
                        chunk = f.read(min(4096, f.tell() + 4096))
                        lines = chunk.split(b"\n") + lines
                        if len(lines) > 1:
                            break
                    # Find last non-empty line
                    for line in reversed(lines):
                        line = line.strip()
                        if line:
                            prev_checksum = hashlib.sha256(line).hexdigest()
                            break
        except Exception:
            prev_checksum = "GENESIS"

    # Build event record (without checksum field)
    record = {
        "id": evt_id,
        "timestamp": now,
        "stage": stage,
        "action": action,
        "subject_id": subject_id,
        "detail": detail,
        "prev_checksum": prev_checksum,
    }

    # Compute checksum of the record
    record_str = json.dumps(record, sort_keys=True, ensure_ascii=False)
    record["checksum"] = hashlib.sha256(record_str.encode("utf-8")).hexdigest()

    # Append to file
    with open(EVENTS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    return record


# ---------------------------------------------------------------------------
# Policy engine
# ---------------------------------------------------------------------------
DEFAULT_POLICY = {
    "version": 1,
    "hard_blocks": [
        {"pattern": r"\beval\s*\(", "desc": "No eval()", "category": "code_execution"},
        {"pattern": r"\bexec\s*\(", "desc": "No exec()", "category": "code_execution"},
        {"pattern": r"\bsubprocess\b", "desc": "No subprocess unless approved", "category": "process", "allowlist_flag": "process"},
        {"pattern": r"\bos\.system\s*\(", "desc": "No os.system()", "category": "process"},
        {"pattern": r"\bsocket\b", "desc": "No raw sockets", "category": "network"},
        {"pattern": r"\burllib\b", "desc": "No urllib unless declared", "category": "network", "allowlist_flag": "network"},
        {"pattern": r"\brequests\b", "desc": "No requests lib", "category": "network"},
        {"pattern": r"\b__import__\s*\(", "desc": "No dynamic imports", "category": "code_execution"},
        {"pattern": "skill-forge", "desc": "No self-modification", "category": "self_modification", "scope": "path"},
    ],
    "soft_warnings": [
        {"pattern": r"\bopen\s*\(", "desc": "File I/O — verify path scope", "penalty": 5},
        {"pattern": r"\bglobals\s*\(", "desc": "globals() access", "penalty": 10},
        {"pattern": r"\bgetattr\s*\(", "desc": "Dynamic attribute access", "penalty": 3},
    ],
    "default_permissions": {
        "filesystem": "deny",
        "network": "deny",
        "process": "deny",
        "secrets": "deny",
    },
}


def load_policy() -> dict:
    """Load policy.json, returning built-in defaults if missing. Seeds file on first call."""
    if POLICY_FILE.exists():
        data = load_json(POLICY_FILE)
        if data and isinstance(data, dict):
            return data
    # Seed policy.json with defaults so users can edit it
    ensure_dirs()
    atomic_write_json(POLICY_FILE, DEFAULT_POLICY)
    return DEFAULT_POLICY


# ---------------------------------------------------------------------------
# JSONL gateway log parser (reused from self-evolver)
# ---------------------------------------------------------------------------
def parse_log_line(raw: str) -> dict | None:
    """Parse a single JSONL gateway log line into a normalised dict."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None

    subsystem = ""
    field0 = obj.get("0", "")
    if isinstance(field0, str):
        try:
            sub_obj = json.loads(field0)
            subsystem = sub_obj.get("subsystem", field0)
        except (json.JSONDecodeError, TypeError):
            subsystem = field0

    field1 = obj.get("1", "")
    if isinstance(field1, dict):
        message = json.dumps(field1, ensure_ascii=False)
    else:
        message = str(field1)

    field2 = obj.get("2", "")
    if field2 and isinstance(field2, str):
        message = field2

    meta = obj.get("_meta", {})
    level = meta.get("logLevelName", "INFO")
    timestamp = obj.get("time", meta.get("date", ""))

    return {
        "subsystem": subsystem,
        "message": message,
        "level": level,
        "timestamp": timestamp,
        "raw": obj,
    }


def iter_log_lines(path: Path):
    """Yield parsed log entries from a JSONL file."""
    if not path.exists():
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            entry = parse_log_line(line)
            if entry is not None:
                yield entry


# ---------------------------------------------------------------------------
# Session log parser (for observe.py)
# ---------------------------------------------------------------------------
def iter_session_messages(days: int = 7):
    """Yield user messages from session JSONL files modified within *days*.

    Each yielded item is a dict with:
        text      - the user's message text
        timestamp - ISO8601 string
        session_id - the session file stem
    """
    if not SESSIONS_DIR.exists():
        return

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_ts = cutoff.timestamp()

    for session_file in SESSIONS_DIR.iterdir():
        if not session_file.name.endswith(".jsonl"):
            continue
        # Skip files not modified recently
        try:
            if session_file.stat().st_mtime < cutoff_ts:
                continue
        except OSError:
            continue

        session_id = session_file.stem
        try:
            with open(session_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except (json.JSONDecodeError, TypeError):
                        continue

                    if obj.get("type") != "message":
                        continue
                    msg = obj.get("message", {})
                    if msg.get("role") != "user":
                        continue

                    content = msg.get("content", [])
                    if not content:
                        continue

                    # Extract text from content blocks
                    text_parts = []
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "text":
                            text_parts.append(block.get("text", ""))
                        elif isinstance(block, str):
                            text_parts.append(block)

                    text = "\n".join(text_parts).strip()
                    if not text:
                        continue

                    timestamp = obj.get("timestamp", msg.get("timestamp", ""))

                    yield {
                        "text": text,
                        "timestamp": str(timestamp),
                        "session_id": session_id,
                    }
        except OSError:
            continue


# ---------------------------------------------------------------------------
# Capsule lookup (shared by review, deploy, scan)
# ---------------------------------------------------------------------------
def find_capsule(skill_name: str, status_filter: str | None = None) -> tuple[dict, dict | None, int | None]:
    """Find the most recently created capsule for *skill_name*.

    Args:
        skill_name: skill name to search for
        status_filter: if set, only match capsules with this status

    Returns:
        (capsules_data, capsule_or_None, index_or_None)
    """
    data = load_json(CAPSULES_FILE, default={"version": 1, "updated_at": "", "capsules": []})
    best = None
    best_idx = None
    for i, cap in enumerate(data.get("capsules", [])):
        if cap.get("skill_name") != skill_name:
            continue
        if status_filter and cap.get("status") != status_filter:
            continue
        # Pick the most recently created capsule
        if best is None or cap.get("created_at", "") > best.get("created_at", ""):
            best = cap
            best_idx = i
    return data, best, best_idx


# ---------------------------------------------------------------------------
# Output helper
# ---------------------------------------------------------------------------
def output(data, as_json: bool = False):
    """Print *data*. If as_json, dump as JSON; otherwise print human-readable."""
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    else:
        if isinstance(data, dict):
            for k, v in data.items():
                print(f"  {k}: {v}")
        elif isinstance(data, list):
            for item in data:
                print(f"  - {item}")
        else:
            print(data)

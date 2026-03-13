# Changelog

All notable changes to Skill-Forge are documented here.

## [1.1.0] - 2026-03-13

### Fixed (Codex Security Review)
- **Scanner bypass** — scanner now checks all file types (`.py`, `.sh`, `.ps1`, `.bat`, `.cmd`) across the entire skill directory, not just `scripts/*.py`
- **Permission bypass** — removed allowlist override for hard blocks; hard blocks are now truly non-negotiable regardless of declared permissions
- **SKILL.md scanning** — scanner now checks documentation body for dangerous instructions, with fenced code blocks excluded to prevent false positives
- **Ambiguous capsule lookup** — shared `find_capsule()` now filters by status and picks the most recently created match (used by scan, review, deploy)
- **Orchestrator silent failure** — `forge.py` full pipeline now checks for review errors instead of silently continuing
- **Crystallization count inflation** — tracks processed observation event IDs to prevent re-counting on subsequent runs
- **`--path` mode side effects** — scanning via `--path` is now read-only (no capsule mutations or event logging)
- **Windows atomic write race** — `atomic_write_json` uses `os.replace()` instead of `unlink` + `rename`
- **Missing checksum tolerance** — event chain verifier now flags records with missing checksum fields as errors
- **Policy file not persisted** — `load_policy()` now seeds `policy.json` to disk on first call so users can edit it
- **Code quality** — replaced `__import__("json")` with direct `json` module usage in `generate.py`

### Added
- `--restore` flag on `rollback.py` to copy backup back to active after rollback
- Shared `find_capsule()` helper in `_common.py` (replaces duplicated `_find_capsule()` in review, deploy, scan)
- `SCANNABLE_EXTENSIONS` constant for configurable file type scanning
- `_collect_scannable_files()` helper for recursive file collection

## [1.0.0] - 2026-03-11

### Added
- Complete 6-stage pipeline: observe → crystallize → generate → scan → review → deploy
- Security scanner with 9 hard block rules and 3 soft warning rules
- Deny-by-default permission model (filesystem, network, process, secrets)
- Template-based skill generation with gene composition
- Machine gate (schema + syntax + scan) and human gate (approve/reject) review system
- Append-only audit trail with SHA-256 hash chain (`events.jsonl`)
- Rollback manifest with file hash snapshots
- Pipeline orchestrator (`forge.py`) with `--status`, `--full`, and partial pipeline modes
- Session log parser for pattern detection across JSONL gateway logs
- Gene confidence scoring (use count + success rate → low/medium/high)
- Capsule lifecycle tracking (staged → promoted → rolled-back)
- Dry-run support on all pipeline stages
- JSON output mode (`--json`) on all CLI commands

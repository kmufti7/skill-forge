#!/usr/bin/env python3
"""Skill-forge: template-based skill generation to staging directory.

Generates SKILL.md + script skeletons from constrained templates.
Never writes to active skills/ — only to staging.

Usage:
    python scripts/generate.py --name daily-digest --description "Summarize morning info"
    python scripts/generate.py --name daily-digest --description "..." --genes gene-abc,gene-def
    python scripts/generate.py --name daily-digest --description "..." --dry-run
    python scripts/generate.py --name daily-digest --description "..." --json
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts._common import (
    STAGING_DIR, SKILLS_DIR, TEMPLATES_DIR, GENES_FILE, CAPSULES_FILE,
    load_json, atomic_write_json, sha256_file, generate_id,
    append_event, ensure_dirs, output,
)


def _validate_name(name: str) -> str | None:
    """Validate skill name. Returns error message or None if valid."""
    if not name:
        return "Skill name cannot be empty"
    if not re.match(r"^[a-z][a-z0-9-]*$", name):
        return "Skill name must be kebab-case (lowercase letters, digits, hyphens)"
    if name == "skill-forge":
        return "Cannot generate a skill named 'skill-forge' (self-modification blocked)"
    if (SKILLS_DIR / name).exists():
        return f"Skill '{name}' already exists in active skills/"
    if (STAGING_DIR / name).exists():
        return f"Skill '{name}' already exists in staging. Remove it first or use a different name."
    return None


def _load_genes(gene_ids: list[str]) -> list[dict]:
    """Load gene records by ID from genes.json."""
    if not gene_ids:
        return []
    data = load_json(GENES_FILE, default={"genes": []})
    genes_by_id = {g["id"]: g for g in data.get("genes", [])}
    found = []
    for gid in gene_ids:
        if gid in genes_by_id:
            found.append(genes_by_id[gid])
    return found


def _build_gene_functions(genes: list[dict]) -> str:
    """Build gene function stubs from gene template_fragments."""
    if not genes:
        return "# No gene functions — implement your skill logic here\npass"

    parts = []
    for gene in genes:
        name = gene.get("name", "unnamed").replace("-", "_")
        desc = gene.get("description", "")
        params = gene.get("parameters", [])
        fragment = gene.get("template_fragment", "pass")
        param_str = ", ".join(params) if params else ""

        func = f'def {name}({param_str}):\n    """{desc}"""\n'
        for line in fragment.splitlines():
            func += f"    {line}\n"
        parts.append(func)

    return "\n\n".join(parts)


def _build_argparse_args(genes: list[dict]) -> str:
    """Build argparse argument lines from gene parameters."""
    if not genes:
        return "# Add arguments as needed"

    seen = set()
    lines = []
    for gene in genes:
        for param in gene.get("parameters", []):
            if param not in seen:
                seen.add(param)
                lines.append(f'    parser.add_argument("--{param}", type=str, help="{param}")')

    return "\n".join(lines) if lines else "# Add arguments as needed"


def _fill_template(template_text: str, replacements: dict) -> str:
    """Replace {{key}} placeholders in template text."""
    result = template_text
    for key, value in replacements.items():
        result = result.replace("{{" + key + "}}", str(value))
    return result


def run_generate(
    name: str,
    description: str,
    gene_ids: list[str] | None = None,
    template: str = "basic",
    dry_run: bool = False,
) -> dict:
    """Generate a skill skeleton into staging."""
    ensure_dirs()

    # Validate
    error = _validate_name(name)
    if error:
        return {"error": error}

    # Load genes
    genes = _load_genes(gene_ids or [])

    # Load templates
    skill_md_tmpl = TEMPLATES_DIR / f"{template}-skill.md.tmpl"
    py_tmpl = TEMPLATES_DIR / f"{template}.py.tmpl"

    if not skill_md_tmpl.exists():
        return {"error": f"Template '{template}-skill.md.tmpl' not found in {TEMPLATES_DIR}"}
    if not py_tmpl.exists():
        return {"error": f"Template '{template}.py.tmpl' not found in {TEMPLATES_DIR}"}

    skill_md_template = skill_md_tmpl.read_text(encoding="utf-8")
    py_template = py_tmpl.read_text(encoding="utf-8")

    # Generate IDs
    capsule_id = generate_id("capsule")
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%d %H:%M UTC")

    # Build template replacements
    gene_functions = _build_gene_functions(genes)
    argparse_args = _build_argparse_args(genes)
    main_script_desc = f"Main entry point for {name}"

    replacements = {
        "skill_name": name,
        "description": description,
        "timestamp": timestamp,
        "capsule_id": capsule_id,
        "gene_functions": gene_functions,
        "argparse_args": argparse_args,
        "main_script_description": main_script_desc,
    }

    # Fill templates
    skill_md_content = _fill_template(skill_md_template, replacements)
    main_py_content = _fill_template(py_template, replacements)

    # Build skill.json
    skill_json_data = {
        "name": name,
        "version": "1.0.0",
        "description": description,
        "entrypoints": [],
        "files": [
            "SKILL.md",
            "skill.json",
            "scripts/main.py",
        ],
    }

    # Build permissions manifest (deny-by-default)
    permissions = {
        "filesystem": [],
        "network": [],
        "process": [],
        "secrets": [],
    }

    if dry_run:
        return {
            "skill_name": name,
            "capsule_id": capsule_id,
            "dry_run": True,
            "files_to_generate": ["SKILL.md", "skill.json", "scripts/main.py"],
            "staging_path": str(STAGING_DIR / name),
            "gene_ids_used": [g["id"] for g in genes],
            "preview": {
                "SKILL.md": skill_md_content[:500],
                "scripts/main.py": main_py_content[:500],
            },
        }

    # Write files to staging
    staging_path = STAGING_DIR / name
    staging_path.mkdir(parents=True, exist_ok=True)
    (staging_path / "scripts").mkdir(parents=True, exist_ok=True)

    (staging_path / "SKILL.md").write_text(skill_md_content, encoding="utf-8")
    (staging_path / "skill.json").write_text(
        json.dumps(skill_json_data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (staging_path / "scripts" / "main.py").write_text(main_py_content, encoding="utf-8")

    # Compute file hashes
    files_hash = {}
    for f in staging_path.rglob("*"):
        if f.is_file():
            rel = str(f.relative_to(staging_path)).replace("\\", "/")
            files_hash[rel] = sha256_file(f)

    # Create capsule record
    capsule = {
        "id": capsule_id,
        "skill_name": name,
        "description": description,
        "status": "staged",
        "gene_ids": [g["id"] for g in genes],
        "permissions": permissions,
        "scan_result": None,
        "review": {
            "machine_gate": "pending",
            "human_gate": "pending",
            "reviewed_at": None,
        },
        "files_hash": files_hash,
        "source_traces": [],
        "sha256": None,
        "created_at": now.isoformat(),
        "promoted_at": None,
        "rolled_back_at": None,
    }

    # Save capsule
    capsules_data = load_json(CAPSULES_FILE, default={"version": 1, "updated_at": "", "capsules": []})
    capsules_data["capsules"].append(capsule)
    capsules_data["updated_at"] = now.isoformat()
    atomic_write_json(CAPSULES_FILE, capsules_data)

    # Log event
    append_event("generate", "capsule_created", capsule_id, f"Generated skill '{name}' to staging")

    return {
        "skill_name": name,
        "capsule_id": capsule_id,
        "staging_path": str(staging_path),
        "files_generated": list(files_hash.keys()),
        "gene_ids_used": [g["id"] for g in genes],
    }


def main():
    parser = argparse.ArgumentParser(description="Skill-forge template-based generator")
    parser.add_argument("--name", type=str, required=True, help="Skill name (kebab-case)")
    parser.add_argument("--description", type=str, required=True, help="One-line description")
    parser.add_argument("--genes", type=str, default="", help="Comma-separated gene IDs")
    parser.add_argument("--template", type=str, default="basic", help="Template name (default: basic)")
    parser.add_argument("--dry-run", action="store_true", help="Preview without writing files")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    gene_ids = [g.strip() for g in args.genes.split(",") if g.strip()] if args.genes else []

    result = run_generate(
        name=args.name,
        description=args.description,
        gene_ids=gene_ids,
        template=args.template,
        dry_run=args.dry_run,
    )

    if args.json:
        output(result, as_json=True)
    else:
        if result.get("error"):
            print(f"  Error: {result['error']}")
            sys.exit(1)

        if result.get("dry_run"):
            print(f"  [DRY RUN] Would generate skill '{result['skill_name']}'")
            print(f"  Capsule ID: {result['capsule_id']}")
            print(f"  Staging path: {result['staging_path']}")
            print(f"  Files: {', '.join(result['files_to_generate'])}")
            if result.get("preview"):
                print(f"\n  --- SKILL.md preview ---")
                print(result["preview"]["SKILL.md"])
        else:
            print(f"  Generated skill '{result['skill_name']}'")
            print(f"  Capsule ID: {result['capsule_id']}")
            print(f"  Staging path: {result['staging_path']}")
            print(f"  Files: {', '.join(result['files_generated'])}")
            print(f"\n  Next: python scripts/scan.py --skill {result['skill_name']}")

    sys.exit(0)


if __name__ == "__main__":
    main()

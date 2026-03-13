---
name: skill-forge
description: Auto-generates new OpenClaw skills from observed user patterns. Secure compiler pipeline with human-review-by-default. Use when the user asks to create a new skill, automate a repeated workflow, or when the bot doesn't have a skill for something the user keeps asking about.
---

# Skill-Forge: The skill that writes skills

Observes user behavior, detects repeated patterns, generates secure skill skeletons, and deploys them after human approval. Every generated skill passes through a security scanner with hard blocks before it can be deployed. Every deployment is reversible in one command.

## Pipeline

```
observe → crystallize → generate → scan → review → deploy
```

1. **Observe** — Scan session logs for repeated user request patterns
2. **Crystallize** — Store qualifying patterns as reusable genes (5+ uses, 75%+ success = high confidence)
3. **Generate** — Create SKILL.md + script skeletons from constrained templates (no open-ended codegen)
4. **Scan** — Security gate with hard blocks (eval, exec, subprocess, socket, urllib) and soft scoring
5. **Review** — Machine gate (schema + syntax + scan) then human gate (approve/reject)
6. **Deploy** — Promote from staging to active skills/ with rollback manifest

## Security Model

- **Deny-by-default permissions**: filesystem, network, process, secrets all denied unless explicitly granted
- **Hard blocks are non-negotiable**: eval(), exec(), subprocess, os.system(), raw sockets cause immediate failure
- **Staging isolation**: generated skills never touch active skills/ until scan + review + deploy
- **Append-only audit trail**: events.jsonl with SHA256 chain for tamper evidence
- **Rollback manifest**: file hashes recorded at promotion; rollback removes in one command

## Scripts

| Script | Purpose |
|---|---|
| `forge.py` | Orchestrator — run full or partial pipeline |
| `observe.py` | Detect repeated patterns from session logs |
| `crystallize.py` | Store patterns as reusable genes |
| `generate.py` | Template-based skill generation to staging |
| `scan.py` | Security scanner with hard blocks + soft scoring |
| `review.py` | Machine gate + human review summary |
| `deploy.py` | Promote from staging to active |
| `rollback.py` | Undo deployment |

## Quick Start

```bash
# Check pipeline status
python scripts/forge.py --status

# Observe patterns from last 7 days
python scripts/observe.py --days 7

# Full pipeline (stops before deploy for human approval)
python scripts/forge.py --full --name my-skill --description "Does X"

# Approve and deploy
python scripts/review.py --skill my-skill --approve
python scripts/deploy.py --skill my-skill

# Rollback if needed
python scripts/rollback.py --skill my-skill
```

## Data Storage

All data stored locally in `~/.openclaw/workspace/memory/skill-forge/`:
- `genes.json` — reusable capability patterns
- `capsules.json` — generated skill records with status tracking
- `events.jsonl` — append-only audit trail (SHA256 chain)
- `rollbacks.json` — promotion snapshots for one-command rollback
- `policy.json` — security rules (hard blocks + soft warnings)
- `staging/` — generated skills staged here before promotion

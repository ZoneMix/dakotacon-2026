# AGENTS.md

Canonical guidance for AI coding agents working on `dakotacon-2026` (public conference presentation repository). `CLAUDE.md` imports this file.

## What This Repo Is

Slide deck (`presentation.md`, 66 slides rendered with [Ostendo](https://github.com/ZoneMix/ostendo)), images (`assets/`), and demo bash scripts (`demos/`) for Bailey Belisario's DakotaCon 2026 talk "Cloud Therapy Session".

## Non-Negotiable Invariants

1. **Public repo hygiene:** Never commit real AWS account IDs, client names, credentials, `.demo_mode`, or local Ostendo runtime state (`.ostendo-state.*.json`). Keep placeholder tokens (`<YOUR_PATH>`, `<YOUR_PROFILE>`) intact in `demos/`.
2. **Simulation mode default:** Demo scripts must default to simulation mode unless `.demo_mode` explicitly contains `live`.
3. **Preserve slide rendering:** Verify Ostendo markdown directives and slide delimiters if editing `presentation.md`.

---
trigger: always_on
description: Mandatory pre-change backup checkpoints, thorough multi-stage verification, and CI/CD pipeline inclusion.
---
# Engineering Hygiene, Backup Checkpoints & CI/CD Standard

1. **Pre-Change Backup Checkpoint:** Before executing major multi-file refactors or session milestones, ensure the current working state is backed up (via a clean Git commit/tag or `.backups/` archive snapshot if Git is unavailable).
2. **Thorough Verification Gate:** Never declare a feature or session complete without running:
   - Formatting & static analysis (`cargo clippy --workspace --all-targets` / `tsc --noEmit`)
   - Full automated test suites (`cargo test --workspace`)
   - Production frontend/bundle build (`npm run build`)
3. **Standard CI/CD Pipelines:** Every project must maintain automated GitHub Actions CI/CD workflows (`.github/workflows/ci.yml`) running formatting, linting, unit tests, and build verification across target platforms on every push and pull request.

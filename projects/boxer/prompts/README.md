# Boxer Review Prompts

First-party prompts and code-notes profile for reviewing Boxer, a C
containerization application for Linux. The review workflow is implemented in
`src/workflows/boxer_patch_review.rs`; `build.rs` bundles these files under the
`boxer/` prompt namespace.

## Layout

| Path | Purpose |
|---|---|
| `review-core.md` | Boxer architecture, review priorities, and source-evidence rules |
| `subsystem/subsystem.md` | Pre-screen orientation for the three Boxer components |
| `false-positive-guide.md` | Evidence requirements and review boundaries |
| `severity.md` | Impact-based severity calibration |
| `report-template.md` | Plain-text inline findings format |
| `notes/profile.toml` | C ownership units, language globs, and agenda selection |
| `notes/agenda/` | Starting questions for generated code notes |

These prompts guide review judgment; the Boxer source at the target revision is
authoritative for implementation behavior.

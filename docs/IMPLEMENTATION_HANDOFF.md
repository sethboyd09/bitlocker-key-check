---
description: Codex implementation handoff and verification limits for BitLocker Key Check
created_by: Codex (OpenAI)
last_updated_by: Codex (OpenAI)
---
# Implementation handoff

Author: **Codex (OpenAI)**. Date: 2026-12-07, America/Chicago.

**Owner request:** implement the second of three tools from Claude's frozen
specification, leave the independent conformance suite untouched, do not run
PowerShell, Python or git, and hand off for Claude's runtime testing.

Read `docs/SPEC.md`, `docs/RESEARCH.md`, both conformance source files, the
sibling Home Assistant checker's README and security policy, the parent
`AGENTS.md`, vault working rules, latest development-log entry and project-ideas
note. Claude's authorship of the specification, research and conformance suite
is preserved. The MIT license already contained Seth Boyd's requested credit.

Created the single-file checker, plain PowerShell test runner, synthetic test
snapshots, README, SECURITY policy, Windows CI and specification notes. The
implementation separates Windows collection, snapshot reading, pure analysis
and rendering. Recovery-password fields are excluded from report and export
objects; output also redacts known secrets and recovery-password patterns.
Key copies and snapshot exports use new-file creation.

Tools used: read-only commands through `cmd.exe`, `apply_patch`, and Node.js for
limited static source/fixture inspection. No plugins installed. No PowerShell,
Python, git, live drive collection, real recovery-password access or runtime
test execution was performed. Runtime compatibility, PSScriptAnalyzer and
conformance results remain for Claude/CI to verify. Do not infer passing tests
from source inspection.

Static inspection found both PowerShell files to be ASCII, with balanced quoted
strings, comments and delimiters in a limited Node.js scanner (not a PowerShell
parser). Both test snapshots parsed as JSON with schema 1 and array
volume/event fields. The temporary scanner was removed after inspection.

Read-only source SHA-256 receipts:

| Source | SHA-256 |
|---|---|
| `docs/SPEC.md` | `524065b9991c937513e067cf3fcc91c89401b87f0f6e16e30a542328e84ad3ad` |
| `docs/RESEARCH.md` | `72f65abb1f37538aa2c8a25132fd83cdeb7b34b555724bed26a0187ef57b1c83` |
| `conformance/make_cases.py` | `7ab6a11f7b57b78cbb8087adab2ee93e9290d219738eb8454e137a29f3e5b34d` |
| `conformance/run.py` | `83784abd2c9e6701568544e4994b2551416de882f3e59d81c73745574d3eb15f` |

Known contract questions are recorded in `SPEC_NOTES.md`, including the
same-drive key-copy conformance expectation. The implementation retains the
specified warning and exit code.

The parent vault and project notes are outside the writable workspace, so this
local handoff records the task without editing those external notes. Claude
can reconcile this entry into the shared development log and project note.
The Owner prohibited Python execution, so vault tidy and the Python-based
phone notification helper were not run.

## Text-report polish — 2026-12-07, Codex (OpenAI)

After the Owner reported Claude's verification green and live runs correct,
split `What to do now:` and numbered step 1 into separate text-report lines.
Steps 2 and 3 retain their own lines. Strengthened the existing end-to-end
warning-text test to require a standalone heading followed immediately by
three separate numbered lines. JSON and analysis are unchanged.

Used cmd.exe reads, Node.js static inspection and apply_patch; no git, Python,
PowerShell, runtime tests, plugins or conformance edits. Claude will run checks.
Shared development log and project-ideas note updated in the current writable
vault. Python vault tidy and notification helper remain unrun per Owner's
execution restriction.

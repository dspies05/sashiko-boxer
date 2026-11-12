# Inline Review Report

Produce a plain-text inline report containing every validated finding, ordered
from highest severity to lowest. Do not add a summary or introductory text.

Each item begins with `- [CRITICAL]`, `- [HIGH]`, `- [MEDIUM]`, or `- [LOW]`,
followed by a concise description, the affected file and function, the trigger,
and the consequence. State `(pre-existing)` when applicable. Do not include
findings that were dismissed or remain inconclusive. Use no code fences or
decorative formatting.

If there are no validated findings, output exactly:

No issues found.

# False Positive Prevention

## Prove the behavior

- Name the changed function, the concrete input or process sequence, and the
  resulting failure. Inspect the complete function and relevant callers before
  concluding that validation or cleanup is missing.
- Treat user-controlled Dockerfile content, paths, command arguments, and
  image data as untrusted only where the actual call path permits that source.
- Do not infer Docker compatibility or a security guarantee from the project's
  Docker-like description; verify what Boxer actually promises.
- Do not dismiss an error-path leak, unchecked failure, stale pointer, or
  inconsistent state as harmless without evidence from the downstream code.

## Standards claims

- Report a changed non-POSIX interface or behavior as requested, but identify
  the exact interface and the relevant POSIX requirement or Linux extension.
- Check Linux syscall edge cases against the relevant man page. Check libc
  availability and behavior against glibc and musl references when a change
  depends on either implementation.
- If an authoritative source is unavailable, do not claim a specification
  violation as fact; route the concern for verification or state the uncertainty.

## Keep review scope useful

- A real defect may be in memory safety, bounds, lifetime, resource cleanup,
  process behavior, filesystem handling, synchronization, or logic. Report the
  exact path and impact.
- Do not report formatting or style preferences, and do not audit commit
  trailers. Commit-message findings are limited to a missing or unclear
  explanation of what changed and why.
- Do not report speculative compilation failures. Report a build integration
  defect only when the changed source/build rules establish it.
- Keep independent failure mechanisms separate, and do not report the same
  root cause multiple times.

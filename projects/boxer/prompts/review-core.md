# Reviewing Boxer

Boxer is a Linux containerization application written in C. It is Docker-like
but intentionally simpler. The repository builds three related products:

- `boxer`: command-line application, including Dockerfile parsing and execution.
- `libboxer`: higher-level library for Dockerfile execution, filesystem layers,
  and the layer cache.
- `libcontainer`: low-level Linux container process support that can be used
  independently of Dockerfile execution and overlay filesystems.

Public interfaces are declared under `lib_headers/`; common support code is in
`src/common/`. Check changes across these boundaries, including the static and
shared-library build products.

## Review priorities

1. **Host and container security.** Determine who controls every input and
   whether namespace, mount, credential, and filesystem setup provides the
   isolation the code promises. A Dockerfile or container process may be
   untrusted.
2. **Memory and bounds safety.** Check pointer validity, allocation sizes,
   integer conversions, buffer boundaries, parser state, and lifetime.
3. **Process and filesystem correctness.** Trace setup, fork/clone/exec, wait,
   error unwinding, descriptor ownership, mounts, root paths, and cleanup.
4. **API and logic correctness.** Verify return values, error-code translation,
   public-header contracts, and the behavior of each modified path.
5. **Synchronization.** Identify threads and processes sharing state; verify
   locks, cache updates, and filesystem operations against concrete races.
6. **Standards and libc compatibility.** Review POSIX contracts, Linux man-page
   edge cases, and glibc-versus-musl availability or behavior as described
   below.

## Standards and portability

Report newly introduced non-POSIX interfaces or behavior, including
Linux-specific APIs, even if they are intentional or needed for a container
feature. Explain the exact standards or portability difference. Do not invent
requirements: verify them against an applicable POSIX specification, Linux
man page, libc documentation/header, or a concrete project contract. If a
source cannot be checked, say so and keep the claim inconclusive.

For each new C library function, declaration, feature-test macro, or behavior,
check whether musl provides it and whether its availability or semantics differ
from glibc. `_GNU_SOURCE` being defined does not by itself establish musl
compatibility.

When a Linux syscall or library function is changed, check its documented
argument constraints, flags, return values, `errno`, interruption behavior,
and edge cases. Relevant references may include `clone(2)`, `mount(2)`,
`unshare(2)`, `execve(2)`, `open(2)`, `chroot(2)`, and `wait(2)`. Cite the
specific manual page or standard rule for a standards finding.

## Evidence

Read the complete changed function and inspect relevant callers, callees,
public declarations, and cleanup paths at the target revision. Use the actual
code to establish the triggering input or process sequence. Treat generated
code notes as context, not proof; a note may describe another revision.

Report only actionable defects or the requested standards/compatibility
violations. Do not report formatting or style preferences. A commit-message
finding may only say that the message fails to explain what changed and why.
Do not require Signed-off-by, `Fixes:`, or other trailers.

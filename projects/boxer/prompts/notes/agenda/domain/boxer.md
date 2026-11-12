# Boxer Containerization Domain

## PROC: Linux Process and Namespace Semantics

- PROC-1: Which process, user, mount, PID, network, or UTS namespace flags are
  used, and what exact semantics and privilege requirements do they imply?
- PROC-2: How do clone/fork, exec, wait, signals, credentials, and child failure
  interact across every setup and teardown path?
- PROC-3: Does the implementation rely on a Linux-only behavior, and is that
  extension documented and accurately handled?

## FS: Root Filesystems and Layer Cache

- FS-1: How are paths, symlinks, mount points, and parent directories resolved
  when reading or writing a container root filesystem?
- FS-2: What makes a layer/cache update atomic, and how are partial copies,
  stale entries, and failed cleanup handled?
- FS-3: Which filesystem syscall flags, permissions, and errno cases affect
  behavior across supported libc implementations?

## BUILD: Dockerfile Parsing and Execution

- BUILD-1: How does parser state handle malformed, empty, long, or incomplete
  instructions, and how does each parse failure release allocated state?
- BUILD-2: How are parsed instructions translated into IR operations, and are
  their arguments and ownership preserved?
- BUILD-3: Which commands or filesystem inputs cross from the Dockerfile into
  process execution, and what bounds and trust checks apply?

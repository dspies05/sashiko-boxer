# Universal Software Engineering Invariants

## LIFE: Resource Lifetimes and Ownership

- LIFE-1: Which functions own, borrow, transfer, or release each allocation,
  descriptor, process handle, mount, and filesystem object?
- LIFE-2: What reverse-order cleanup is required after partial initialization,
  syscall failure, cancellation, or child-process exit?
- LIFE-3: Which pointer or handle becomes invalid after free, close, reallocation,
  fork, or context release?

## FLOW: Error Handling and Control Flow

- FLOW-1: What exact return convention does each fallible helper use, and are
  its callers checking the right success and failure values?
- FLOW-2: Do all branches preserve the original error while completing required
  cleanup?
- FLOW-3: Which boundary values, empty inputs, and retry paths change loop or
  state-machine progress?

## SYNC: Shared State and Synchronization

- SYNC-1: Which state is shared between threads, processes, or library callers,
  and what synchronizes each read-modify-write sequence?
- SYNC-2: Can filesystem or cache operations interleave to expose a partial
  update, stale entry, or lost update?
- SYNC-3: Can a lock be held across a blocking syscall or reentrant callback?

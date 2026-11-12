# Boxer Components

Use the changed paths and symbols to identify the relevant component. A patch
may cross several of these boundaries:

- `src/boxer/`: command-line entry point and Dockerfile parser.
- `src/libboxer/`: high-level API, execution, filesystem helpers, hash support,
  intermediate representation, and layer cache.
- `src/libcontainer/`: low-level container process creation.
- `src/common/`: shared logging, errors, utility code, and generic containers.
- `lib_headers/`: public library API contracts and error-code definitions.

When a public type, function, or error code changes, inspect every caller and
implementation in the affected components. For filesystem or container
changes, follow setup through all error exits and teardown paths.

# C Language and ABI Semantics

## MEM: Pointers, Allocation, and Object Lifetime

- MEM-1: Are allocation sizes and copy lengths measured in bytes and checked
  before arithmetic or allocation?
- MEM-2: Can a pointer outlive its allocation, point into a moved buffer, or
  refer to an object released by another component?
- MEM-3: Do all error paths avoid leaks, double frees, and use-after-free?

## ARITH: Integer and Buffer Boundaries

- ARITH-1: Can integer promotion, signedness, truncation, or overflow change a
  length, offset, index, or syscall argument?
- ARITH-2: Are terminators, array bounds, and zero-length cases handled before
  pointer arithmetic, copying, or string operations?
- ARITH-3: Do format strings and variadic arguments use compatible types?

## ABI: C Interfaces and Runtime Compatibility

- ABI-1: Do public function declarations, definitions, callbacks, and callers
  agree on types, qualifiers, ownership, and error conventions?
- ABI-2: Are feature-test macros and non-standard declarations required by the
  change, and are they available under both glibc and musl?
- ABI-3: Could struct layout, enum values, or exported error codes break an
  existing static or shared-library consumer?

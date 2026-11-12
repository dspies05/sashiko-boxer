# Severity Levels

Assign severity from the demonstrated impact and reachability, not from the
amount of code changed. State the concrete trigger and consequence in
`severity_explanation`. A real functional defect is normally `Medium` unless
its demonstrated impact warrants a higher or lower level.

## Critical

Host compromise, container escape, host memory corruption or disclosure, or
untrusted container input that can reliably cause host code execution. The
report must show the attacker-controlled input, reachable path, and boundary
crossed.

## High

Severe breakage on a normal primary path, such as Boxer failing to execute
ordinary container builds, a common operation corrupting persistent layer
state, or a reachable process/filesystem failure that prevents cleanup or
leaves the host in an unsafe state.

## Medium

A verified functional or security defect with contained impact: incorrect
container behavior, a failure on a valid edge case, a resource leak on an
error path, or a race with a concrete but limited trigger.

## Low

A narrow edge-case defect, defensive hardening issue, or a non-POSIX or
glibc/musl compatibility difference that does not cause a more serious
demonstrated failure. Standards and portability violations should still be
reported as requested; calibrate their severity to actual compatibility
impact.

Do not elevate a speculative claim. Verify API semantics and environmental
assumptions before assigning severity.

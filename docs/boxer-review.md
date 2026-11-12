# Reviewing Boxer

Sashiko's Boxer profile is for local review of commits in the Boxer C/Linux
containerization repository. From a Boxer checkout, run:

```bash
sashiko review --project boxer
```

You can also select it with `SASHIKO_PROJECT=boxer` or
`[project] kind = "boxer"` in `Settings.toml`. The profile uses the `master`
branch and recognizes the Boxer upstream repository URL configured in Sashiko.
It is a local-review pilot; it does not configure a public instance or mailing
list integration.

The mandatory analysis stages cover intent, implementation, execution flow,
and POSIX/Linux/libc portability. Optional stages cover resource management,
concurrency, and security. Portability review checks applicable standards and
Linux man-page edge cases, flags newly introduced non-POSIX behavior even
when intentional, and checks relevant glibc/musl differences. There is no
source-formatting or style-review stage.

Commit-message review is limited to whether the message clearly explains what
changed and why. It does not require or audit `Fixes:`, `Signed-off-by:`, or
other trailers. Boxer-specific C code notes are generated from the target
checkout and cover `boxer`, `libboxer`, and `libcontainer`.

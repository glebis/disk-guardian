# Cleanup adapter compatibility assessment

Status: blocked pending a product-scope decision. Cleanup remains disabled.

The MVP specification names Mole and Disk Cleanup as versioned safe-mode
capabilities. Their current supported integration surfaces do not satisfy Disk
Guardian's security boundary, so neither project can be embedded or wrapped as
an executable adapter without changing the specification.

## Mole

[Mole](https://github.com/tw93/Mole) is GPL-3.0 and exposes cleanup through its
CLI/TUI. The launcher dispatches cleanup to
[`bin/clean.sh`](https://github.com/tw93/Mole/blob/main/bin/clean.sh), which
sources shell modules under
[`lib/clean`](https://github.com/tw93/Mole/tree/main/lib/clean). Its Go module
does not provide the cleanup engine as a supported library API.

Mole provides a human-readable dry run and path whitelist, but cleanup can
request sudo, inspect or mutate system locations, and perform permanent
deletion. Cancellation is process-signal handling rather than a structured
cooperative API. Calling it would require process execution and would not bind
an immutable structured preview to the later cleanup.

Authoritative upstream references:

- [repository and usage](https://github.com/tw93/Mole)
- [command dispatcher](https://github.com/tw93/Mole/blob/main/mole)
- [security audit](https://github.com/tw93/Mole/blob/main/SECURITY_AUDIT.md)
- [license](https://github.com/tw93/Mole/blob/main/LICENSE)

## Disk Cleanup

The named Disk Cleanup implementation is the Python skill in
[`glebis/claude-skills`](https://github.com/glebis/claude-skills/tree/main/skills/disk-cleanup).
It is a command-oriented skill, not a documented stable library. Its
[`clean.py`](https://github.com/glebis/claude-skills/blob/main/skills/disk-cleanup/scripts/clean.py)
workflow supports dry-run output and target IDs, but it invokes subprocesses
for Trash, disk inspection, app control, simulator cleanup, package-manager
operations, and other targets. Preview and execution rescan independently, and
there is no cancellation token or structured progress API.

Authoritative upstream references:

- [skill contract](https://github.com/glebis/claude-skills/blob/main/skills/disk-cleanup/SKILL.md)
- [cleanup executor](https://github.com/glebis/claude-skills/blob/main/skills/disk-cleanup/scripts/clean.py)
- [target registry](https://github.com/glebis/claude-skills/blob/main/skills/disk-cleanup/targets.json)
- [license](https://github.com/glebis/claude-skills/blob/main/LICENSE)

## Required decision

Choose one of these directions before implementing destructive behavior:

1. Amend the MVP to use a Guardian-owned native cleanup adapter. It would use
   a compiled user-only target registry, immutable entry identities and preview
   digest, immediate ownership/no-symlink revalidation, direct macOS Trash APIs,
   byte/count/time limits, structured progress, and cooperative cancellation.
2. Obtain or create supported embeddable APIs in Mole and Disk Cleanup that
   provide the same guarantees, then version those APIs as Guardian adapters.
3. Relax the no-process/no-system/no-root constraints explicitly. This is not
   recommended and would require a new threat model and approval architecture.

Until that decision is made, Mole and Disk Cleanup may be shown only as
external advisory tools that the user launches independently. Guardian must not
invoke them, and no branded placeholder profile should imply otherwise.

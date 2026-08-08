# `@disk-guardian/trash`

A minimal N-API addon that moves exactly one filesystem item to the current
user's Trash through `-[NSFileManager trashItemAtURL:resultingItemURL:error:]`.

This is the mechanism required by `docs/destructive-readiness-spec.md` §9.1.
There is no subprocess, no `osascript`, no AppleScript, no shell, no `trash`
CLI, and no `rm` — every one of those reintroduces the command-string surface
that product-spec §12.1 forbids.

## API

```js
const { trashItem } = require("@disk-guardian/trash");

const { trashedPath } = trashItem("/Users/me/Library/Caches/example/blob");
```

`trashItem(absolutePath)` is synchronous and affects exactly one item. There is
no argument vector, no options object, no glob, no recursion flag, and no batch
form: a batch API would move the per-entry revalidation boundary into native
code where it cannot be audited alongside the rest of the protocol.

`trashedPath` is the file-system path of the API's `resultingItemURL`. If the
system call succeeds but returns no resulting URL, that is an error rather than
a success with an empty string — put-back reporting depends on it.

### Errors

| `error.code` | Cause |
| --- | --- |
| `invalid_path` | The argument is missing, is not a string, or is not an absolute path. |
| `trash_failed` | `NSFileManager` reported a failure (the message is the `NSError`'s `localizedDescription`), or it succeeded without a resulting item URL. |

The addon never retries, never falls back to another mechanism, and never
deletes. It performs no path resolution, no symlink handling, and no validation
beyond the absolute-path check. All policy lives in JavaScript, in the protocol
of spec §7, where it is testable.

## Loading contract

Consumers `require("@disk-guardian/trash")`. If the module or its compiled
binary is absent, the `require` throws. Callers must treat that as **cleanup
unavailable** and fail closed: preview compilation, cleanup receipt import, and
cleanup start all reject with a typed unavailable reason (spec §9.4). Read-only
monitoring, diagnostics, and scan execution continue normally.

Guardian never substitutes a different deletion mechanism, and never degrades to
deleting instead of trashing.

## Repository wiring

The repository root has no npm workspaces and no dependency section, and its
`npm test` is a bare `node --test` over the whole tree. This package is
therefore **not** wired into the root `package.json`: doing so would make a
plain root `npm install` compile native code (which spec §9.3 explicitly rules
out in favour of prebuilt, signed, hash-pinned binaries) and would pull a
suite that really moves files to Trash into the root test run.

Until the packaging work of §9.3 lands, the executor resolves the addon by its
path relative to the repository root:

```js
require("../native/trash");        // from a module directly under src/
```

Adjust the number of `../` segments to the requiring module's depth, and keep
the `require` inside the failure-closed guard described above.

## Build and test

```sh
cd native/trash
npm install   # runs node-gyp rebuild
npm test
```

`npm test` runs `addon-check.js`, which creates a fixture under `$HOME` (not
`os.tmpdir()`, which may sit on a different volume), trashes it, asserts the
reported path exists while the original no longer does, and then removes the
trashed item and the fixture directory.

Spec §9.3 additionally requires universal (`arm64` + `x86_64`) prebuilt
binaries, Developer ID signing inside the notarization submission, a hardened
runtime that does not need `disable-library-validation`, and a binary hash
pinned and verified by the test suite. None of that is implemented here; this
package currently provides only the source and the local build.

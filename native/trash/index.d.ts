/**
 * Minimal binding over `-[NSFileManager trashItemAtURL:resultingItemURL:error:]`.
 *
 * Loading contract: consumers `require("@disk-guardian/trash")`. If the module
 * or its compiled binary is absent, the `require` itself throws. Callers must
 * treat that as cleanup being unavailable and fail closed — there is no
 * fallback deletion mechanism, and Guardian never degrades to deleting instead
 * of trashing (destructive-readiness spec §9.4).
 */

export interface TrashResult {
  /** File-system path of the API's `resultingItemURL`, never empty. */
  trashedPath: string;
}

/**
 * Moves exactly one item to the current user's Trash.
 *
 * Synchronous, non-recursive, single-item. It performs no path resolution, no
 * symlink handling, and no validation beyond the absolute-path check and what
 * the system API itself does. It never retries, never falls back, and never
 * deletes.
 *
 * @param absolutePath Absolute path of the item to trash.
 * @throws Error with `code === "invalid_path"` if the argument is not an
 *   absolute path string.
 * @throws Error with `code === "trash_failed"` if `NSFileManager` reports a
 *   failure (message is the `NSError`'s `localizedDescription`) or succeeds
 *   without returning a resulting item URL.
 */
export function trashItem(absolutePath: string): TrashResult;

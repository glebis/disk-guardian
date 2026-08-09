// Cleanup-selection facts the app is allowed to know locally. Anything that
// resolves a path, compiles a manifest, or mutates a file lives in the Guardian
// service, never here.

import type { DiagnosticCandidate, DiagnosticScopeId } from "./types";

/**
 * Allowed roots of the `guardian.cleanup.trash` v1 profile
 * (destructive-readiness spec §5.2). `user.trash` is deliberately absent, so
 * Trash candidates are shown as evidence but are not selectable.
 */
export const CLEANUP_ALLOWED_SCOPES: readonly DiagnosticScopeId[] = [
  "user.caches",
  "user.downloads",
  "user.developer-builds",
];

/** Cleanup profiles are the only ones whose runs move anything. */
export function isCleanupRun(profileId: string): boolean {
  return profileId.startsWith("guardian.cleanup.");
}

export function isSelectableScope(scope: string): boolean {
  return (CLEANUP_ALLOWED_SCOPES as readonly string[]).includes(scope);
}

/** Stable per-candidate selection key. Scope-relative; never an absolute path. */
export function candidateKey(candidate: Pick<DiagnosticCandidate, "scope" | "relativePath">): string {
  return `${candidate.scope}:${candidate.relativePath}`;
}

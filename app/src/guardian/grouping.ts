// Subtree grouping for diagnostic candidates.
//
// A bounded scan ranks entries by size, so an ancestor and its one heavy
// descendant both appear, at the same size, as separate candidates. Rendering
// them as peers would invite a selection covering the same bytes twice. This
// module folds each containment chain into one cluster whose selectable unit is
// the shallowest candidate: moving that entry to Trash takes everything below
// it with it.

import { parseBytes } from "./format";
import type { DiagnosticCandidate, DiagnosticScopeId } from "./types";

/**
 * A descendant this close in size to its cluster root is the same bytes seen
 * again, not an additional finding, so the chain collapses to one row.
 */
export const NEAR_EQUAL_PERCENT = 95n;

export interface CandidateRow {
  key: string;
  candidate: DiagnosticCandidate;
  /** Last path segment — the name a person would recognise. */
  title: string;
  /** Only a cluster root is selectable; anything below it is already covered. */
  selectable: boolean;
  /** Title of the cluster root when this row sits inside it. */
  insideOf: string | null;
  /** Root-relative path of the deepest near-equal descendant, if any. */
  contains: string | null;
}

export interface ScopeGroup {
  scope: DiagnosticScopeId;
  rows: CandidateRow[];
  /** Sum over cluster roots, so a chain contributes its bytes exactly once. */
  totalBytes: bigint;
  clusterCount: number;
}

export function lastSegment(path: string): string {
  const segments = path.split("/").filter(Boolean);
  return segments.length > 0 ? segments[segments.length - 1] : path;
}

function depthOf(path: string): number {
  return path.split("/").filter(Boolean).length;
}

function isDescendant(path: string, ancestor: string): boolean {
  return path.startsWith(`${ancestor}/`);
}

/** Keeps both ends of a long path readable and elides the middle. */
export function truncateMiddle(path: string, max = 46): string {
  if (path.length <= max) return path;
  const head = Math.ceil((max - 1) / 2);
  const tail = max - 1 - head;
  return `${path.slice(0, head)}…${path.slice(path.length - tail)}`;
}

/**
 * Clusters candidates by containment within each scope, preserving the order
 * in which scopes first appear in the report.
 *
 * A cluster collapses to its root when any member is within
 * `NEAR_EQUAL_PERCENT` of the root's size. Otherwise the members are genuinely
 * different findings and each gets its own row — but the deeper rows stay
 * unselectable, because selecting one alongside its ancestor would describe the
 * same bytes twice.
 */
export function groupCandidates(candidates: DiagnosticCandidate[]): ScopeGroup[] {
  const order: DiagnosticScopeId[] = [];
  const byScope = new Map<DiagnosticScopeId, DiagnosticCandidate[]>();
  for (const candidate of candidates) {
    if (!byScope.has(candidate.scope)) {
      byScope.set(candidate.scope, []);
      order.push(candidate.scope);
    }
    byScope.get(candidate.scope)!.push(candidate);
  }

  return order.map((scope) => {
    const scoped = [...byScope.get(scope)!].sort((a, b) =>
      a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0,
    );

    // Sorted bytewise, an ancestor always precedes its descendants.
    const clusters: DiagnosticCandidate[][] = [];
    for (const candidate of scoped) {
      const current = clusters[clusters.length - 1];
      if (current && isDescendant(candidate.relativePath, current[0].relativePath)) {
        current.push(candidate);
      } else {
        clusters.push([candidate]);
      }
    }

    const rows: CandidateRow[] = [];
    let totalBytes = 0n;
    for (const cluster of clusters) {
      const [root, ...members] = cluster;
      const rootBytes = parseBytes(root.bytes);
      totalBytes += rootBytes;

      const nearEqual = members.filter(
        (member) => parseBytes(member.bytes) * 100n >= rootBytes * NEAR_EQUAL_PERCENT,
      );

      if (nearEqual.length > 0) {
        const deepest = nearEqual.reduce((best, member) =>
          depthOf(member.relativePath) >= depthOf(best.relativePath) ? member : best,
        );
        rows.push({
          key: rowKey(root),
          candidate: root,
          title: lastSegment(root.relativePath),
          selectable: true,
          insideOf: null,
          contains: deepest.relativePath.slice(root.relativePath.length + 1),
        });
        continue;
      }

      const rootTitle = lastSegment(root.relativePath);
      rows.push({
        key: rowKey(root),
        candidate: root,
        title: rootTitle,
        selectable: true,
        insideOf: null,
        contains: null,
      });
      for (const member of members) {
        rows.push({
          key: rowKey(member),
          candidate: member,
          title: lastSegment(member.relativePath),
          selectable: false,
          insideOf: rootTitle,
          contains: null,
        });
      }
    }

    return { scope, rows, totalBytes, clusterCount: clusters.length };
  });
}

function rowKey(candidate: DiagnosticCandidate): string {
  return `${candidate.scope}:${candidate.relativePath}`;
}

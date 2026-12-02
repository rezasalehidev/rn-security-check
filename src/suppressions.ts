const SUPPRESSION_PATTERN =
  /(?:\/\/|\/\*|<!--)\s*rnsec-ignore(?:\s+([A-Z0-9_,\s-]+?))?(?:\s*\*\/|\s*-->)?$/i;

function parseSuppressedIds(lineText: string): Set<string> | 'all' | null {
  const match = SUPPRESSION_PATTERN.exec(lineText.trim());
  if (!match) {
    return null;
  }

  const rawList = match[1]?.trim();
  if (!rawList) {
    return 'all';
  }

  const ids = rawList
    .split(/[,\s]+/)
    .map((id) => id.trim().toUpperCase())
    .filter(Boolean);
  return ids.length > 0 ? new Set(ids) : 'all';
}

/**
 * Checks whether a finding at `line` (1-based) is suppressed by a `rnsec-ignore`
 * comment on the same line or the immediately preceding line.
 */
export function isFindingSuppressed(
  lines: readonly string[],
  line: number,
  ruleId: string
): boolean {
  const normalizedRule = ruleId.toUpperCase();
  const candidates = [lines[line - 1], lines[line - 2]];

  for (const text of candidates) {
    if (!text) {
      continue;
    }
    const parsed = parseSuppressedIds(text);
    if (parsed === 'all') {
      return true;
    }
    if (parsed && parsed.has(normalizedRule)) {
      return true;
    }
  }

  return false;
}

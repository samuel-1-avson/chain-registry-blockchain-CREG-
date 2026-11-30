// Input validation for evidence queries (audit finding 17).

/**
 * Parse a committee epoch. Only whole, non-negative numbers that fit the Rust
 * `u64` command argument exactly (as a JavaScript safe integer) are accepted.
 */
export function parseEpoch(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d{1,16}$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

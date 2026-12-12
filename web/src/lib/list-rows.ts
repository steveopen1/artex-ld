export function pickRows<T>(primary: readonly T[] | null | undefined, fallback: T[]): T[] {
  return primary && primary.length > 0 ? (primary as T[]) : fallback;
}

export function rowsEmpty(rows: readonly unknown[] | null | undefined): boolean {
  return !rows || rows.length === 0;
}

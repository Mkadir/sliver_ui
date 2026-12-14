const SIZE_KEY = 'sliverui-implant-sizes'

function readSizes(): Record<string, number> {
  try {
    const raw = localStorage.getItem(SIZE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== 'object') return {}
    return parsed as Record<string, number>
  } catch {
    return {}
  }
}

export function implantSizes(): Record<string, number> {
  return readSizes()
}

export function implantSizeFor(name: string): number | undefined {
  const n = readSizes()[name]
  return typeof n === 'number' && n > 0 ? n : undefined
}

/** Stores the raw artifact size (bytes) for a build name so the table can show it. */
export function rememberImplantSize(name: string, bytes?: number): void {
  if (!name || !bytes || bytes <= 0) return
  const map = readSizes()
  map[name] = bytes
  try {
    localStorage.setItem(SIZE_KEY, JSON.stringify(map))
  } catch {
    /* quota */
  }
}

/** Operator-facing size label: bytes → "10.4 MB" / "512 KB" / "12 B". */
export function formatBytes(n?: number): string {
  if (!n || n <= 0) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

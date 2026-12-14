const KEY = 'sliverui-terminal-shell'

// Shells the backend accepts per target OS (mirror of api.shellPathFor).
const ALLOWED: Record<string, string[]> = {
  windows: ['auto', 'cmd', 'powershell', 'pwsh'],
  linux: ['auto', 'bash', 'sh', 'zsh'],
  darwin: ['auto', 'bash', 'sh', 'zsh'],
  freebsd: ['auto', 'sh'],
}

function readPrefs(): Record<string, string> {
  try {
    const raw = localStorage.getItem(KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== 'object') return {}
    return parsed as Record<string, string>
  } catch {
    return {}
  }
}

/** Last shell picked for this OS, or undefined when nothing (valid) is stored. */
export function shellPrefFor(os: string): string | undefined {
  const key = os.toLowerCase()
  const allowed = ALLOWED[key]
  if (!allowed) return undefined
  const saved = readPrefs()[key]
  return saved && allowed.includes(saved) ? saved : undefined
}

/** Remember the shell for an OS. Unknown OS or invalid choice is ignored. */
export function rememberShellPref(os: string, choice: string): void {
  const key = os.toLowerCase()
  const allowed = ALLOWED[key]
  if (!allowed || !allowed.includes(choice)) return
  const prefs = readPrefs()
  prefs[key] = choice
  try {
    localStorage.setItem(KEY, JSON.stringify(prefs))
  } catch {
    /* quota */
  }
}

export function clearShellPrefs(): void {
  try {
    localStorage.removeItem(KEY)
  } catch {
    /* ignore */
  }
}

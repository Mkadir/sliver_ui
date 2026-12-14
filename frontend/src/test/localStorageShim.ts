/**
 * Node 26 exposes a webstorage `localStorage` global that stays `undefined`
 * unless the process is started with `--localstorage-file`. It shadows the jsdom
 * implementation, so `localStorage.getItem` throws during the i18n side-effect
 * import in the test setup. Provide an in-memory shim when the global is missing
 * (test-only; the browser build never imports this file).
 */
type StorageLike = {
  getItem: (key: string) => string | null
  setItem: (key: string, value: string) => void
  removeItem: (key: string) => void
  clear: () => void
  key: (index: number) => string | null
  readonly length: number
}

export function memoryStorage(): StorageLike {
  const store = new Map<string, string>()
  return {
    getItem: (key) => (store.has(key) ? (store.get(key) as string) : null),
    setItem: (key, value) => {
      store.set(key, String(value))
    },
    removeItem: (key) => {
      store.delete(key)
    },
    clear: () => store.clear(),
    key: (index) => Array.from(store.keys())[index] ?? null,
    get length() {
      return store.size
    },
  }
}

if (typeof globalThis.localStorage === 'undefined') {
  const shim = memoryStorage()
  Object.defineProperty(globalThis, 'localStorage', {
    value: shim,
    configurable: true,
    writable: true,
  })
  if (typeof window !== 'undefined' && typeof window.localStorage === 'undefined') {
    Object.defineProperty(window, 'localStorage', {
      value: shim,
      configurable: true,
      writable: true,
    })
  }
}

import { createContext, useContext, useEffect, useRef, useState, useCallback, type ReactNode } from 'react'
import { api } from './api'
import { backoffDelay } from './reconnect'
import type { OverviewCounts } from './types'

export const EMPTY_COUNTS: OverviewCounts = { sessions: 0, beacons: 0, jobs: 0, builders: 0, socks: 0 }

/** Connection state reported by GET /api/info (mirrors the backend supervisor). */
export type ConnectionState = 'connected' | 'reconnecting' | 'disconnected'

interface ConnectionValue {
  connected: boolean
  state: ConnectionState
  /** Re-dial attempts the backend supervisor has made (0 when healthy). */
  attempts: number
  lastError: string
  version: string
  counts: OverviewCounts
  ready: boolean
  refresh: () => Promise<void>
}

const ConnectionContext = createContext<ConnectionValue>({
  connected: false,
  state: 'disconnected',
  attempts: 0,
  lastError: '',
  version: '',
  counts: EMPTY_COUNTS,
  ready: false,
  refresh: async () => {},
})

export function useConnection(): ConnectionValue {
  return useContext(ConnectionContext)
}

export function ConnectionProvider({ children, interval = 5000 }: { children: ReactNode; interval?: number }) {
  const [connected, setConnected] = useState(false)
  const [state, setState] = useState<ConnectionState>('disconnected')
  const [attempts, setAttempts] = useState(0)
  const [lastError, setLastError] = useState('')
  const [version, setVersion] = useState('')
  const [counts, setCounts] = useState<OverviewCounts>(EMPTY_COUNTS)
  const [ready, setReady] = useState(false)

  // True while the backend is re-dialing the teamserver: the counts stay on screen
  // (stale) instead of flashing to zero on every teamserver restart.
  const reconnectingRef = useRef(false)

  const refresh = useCallback(async () => {
    let current
    try {
      current = await api.info()
    } catch (e) {
      reconnectingRef.current = true
      setConnected(false)
      setState('reconnecting')
      setLastError((e as Error).message)
      setReady(true)
      return
    }
    const nextState: ConnectionState =
      current.state === 'reconnecting' || current.state === 'disconnected'
        ? current.state
        : current.connected
          ? 'connected'
          : 'disconnected'
    reconnectingRef.current = nextState === 'reconnecting'
    setConnected(!!current.connected)
    setState(nextState)
    setAttempts(current.attempts || 0)
    setLastError(current.error || '')
    if (current.version) setVersion(current.version)
    if (!current.connected) {
      // Keep the last counts while reconnecting (no flicker), clear them when the
      // operator really is disconnected.
      if (nextState === 'disconnected') setCounts(EMPTY_COUNTS)
      setReady(true)
      return
    }
    try {
      const ov = await api.overview()
      setCounts(ov.counts)
    } catch {
      // A timeout while collecting badges must not make the server appear disconnected.
    }
    setReady(true)
  }, [])

  useEffect(() => {
    let stopped = false
    let timer: number | undefined
    let failures = 0

    const schedule = (delay: number) => {
      if (stopped) return
      timer = window.setTimeout(tick, delay)
    }

    const tick = () => {
      if (stopped) return
      void refresh().finally(() => {
        if (stopped) return
        failures = reconnectingRef.current ? failures + 1 : 0
        // Healthy: poll on the configured interval. Reconnecting: back off a bit so
        // a long teamserver restart does not hammer the API from every open tab.
        schedule(failures === 0 ? interval : Math.max(interval, backoffDelay(failures - 1, 2000, 15000)))
      })
    }

    tick()
    return () => {
      stopped = true
      if (timer !== undefined) window.clearTimeout(timer)
    }
  }, [refresh, interval])

  return (
    <ConnectionContext.Provider
      value={{ connected, state, attempts, lastError, version, counts, ready, refresh }}
    >
      {children}
    </ConnectionContext.Provider>
  )
}

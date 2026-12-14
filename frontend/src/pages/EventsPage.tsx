import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, wsUrl } from '../lib/api'
import { backoffDelay } from '../lib/reconnect'
import type { Event } from '../lib/types'
import DataTable, { type Column } from '../components/common/DataTable'
import StatusBadge, { type StatusTone } from '../components/common/StatusBadge'
import './pages.css'

type WsEventMsg = { type: 'snapshot'; events?: Event[] } | { type: 'event'; event?: Event }

function badgeTone(type: string): StatusTone {
  if (type.includes('SessionOpened') || type.includes('Started')) return 'green'
  if (type.includes('SessionClosed') || type.includes('Stopped') || type.includes('Error')) return 'red'
  if (type.includes('Listener') || type.includes('Job')) return 'blue'
  return 'yellow'
}

function describe(e: Event): string {
  if (e.Session) return `${e.Session.Name} @ ${e.Session.Hostname} (${e.Session.RemoteAddress})`
  if (e.Beacon) return `${e.Beacon.Name} @ ${e.Beacon.Hostname} (${e.Beacon.RemoteAddress})`
  if (e.Job) return `${e.Job.Name} (${e.Job.Protocol}:${e.Job.Port})`
  if (e.Err) return e.Err
  if (typeof e.Data?.description === 'string' && e.Data.description) {
    return e.Data.description
  }
  return JSON.stringify(e.Data || {}).slice(0, 160)
}

export default function EventsPage() {
  const [events, setEvents] = useState<Event[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState<'all' | 'session' | 'beacon' | 'listener'>('all')
  const [live, setLive] = useState(false)
  const liveRef = useRef(false)
  const { t } = useTranslation()

  const load = async () => {
    try {
      const data = await api.events()
      setEvents(data.events || [])
      setError('')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
    let ws: WebSocket | null = null
    let stopped = false
    let attempts = 0
    let retry: number | undefined

    // The backend restarts (or the network blips) close this socket. Re-open it
    // with backoff instead of silently falling back to 8 s polling; the server
    // sends a fresh snapshot on connect, so no events are lost in the UI.
    const open = () => {
      if (stopped) return
      try {
        ws = new WebSocket(wsUrl('/ws/events'))
      } catch {
        liveRef.current = false
        setLive(false)
        scheduleReconnect()
        return
      }
      ws.onopen = () => {
        if (stopped) return
        attempts = 0
        liveRef.current = true
        setLive(true)
      }
      ws.onclose = () => {
        if (stopped) return
        liveRef.current = false
        setLive(false)
        scheduleReconnect()
      }
      ws.onerror = () => {
        // onclose follows; it schedules the retry.
        liveRef.current = false
        setLive(false)
      }
      ws.onmessage = (msg) => {
        try {
          const m = JSON.parse(String(msg.data)) as WsEventMsg
          if (m.type === 'snapshot' && m.events) {
            setEvents(m.events)
            setError('')
            setLoading(false)
          } else if (m.type === 'event' && m.event) {
            const next = m.event
            setEvents((prev) => [next, ...prev].slice(0, 500))
          }
        } catch {
          /* ignore malformed frames */
        }
      }
    }

    const scheduleReconnect = () => {
      if (stopped) return
      const delay = backoffDelay(attempts, 1000, 15000)
      attempts += 1
      retry = window.setTimeout(open, delay)
    }

    open()
    const timer = setInterval(() => {
      if (!liveRef.current) void load()
    }, 8000)
    return () => {
      stopped = true
      clearInterval(timer)
      if (retry !== undefined) window.clearTimeout(retry)
      if (ws) ws.close()
    }
  }, [])

  const filtered = useMemo(() => {
    if (filter === 'all') return events
    if (filter === 'session') return events.filter((e) => !!e.Session)
    if (filter === 'beacon') return events.filter((e) => !!e.Beacon)
    return events.filter((e) => !!e.Job)
  }, [events, filter])

  const columns: Column<Event>[] = [
    {
      key: 'Type',
      label: t('events.thType'),
      sortable: true,
      render: (e) => <StatusBadge tone={badgeTone(e.Type)}>{e.Type}</StatusBadge>,
    },
    { key: 'Details', label: t('events.thDetails'), render: (e) => <span className="mono">{describe(e)}</span> },
  ]

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <div className="page-title">{t('events.title')}</div>
          <div className="page-sub">{t('events.sub')}</div>
        </div>
        <div className="toolbar">
          <span className="live-pill">
            <span className={`dot ${live ? 'ok' : 'bad'}`} />
            {live ? t('events.live') : t('events.polling')}
          </span>
          <div className="seg">
            {(['all', 'session', 'beacon', 'listener'] as const).map((f) => (
              <button type="button" key={f} className={filter === f ? 'active' : ''} onClick={() => setFilter(f)}>
                {f === 'all'
                  ? t('events.filterAll')
                  : f === 'session'
                    ? t('events.filterSessions')
                    : f === 'beacon'
                      ? t('events.filterBeacons')
                      : t('events.filterListeners')}
              </button>
            ))}
          </div>
          <button type="button" className="btn" onClick={load}>
            {t('common.refresh')}
          </button>
        </div>
      </div>
      {error && <div className="error-banner">{error}</div>}
      <div className="card card-flush">
        <DataTable
          columns={columns}
          rows={filtered}
          rowKey={(e, i) => `${i}-${e.Type}`}
          loading={loading}
          empty={t('events.empty')}
        />
      </div>
    </div>
  )
}

import { useEffect, useRef, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { api, wsUrl } from '../lib/api'
import { rememberShellPref, shellPrefFor } from '../lib/shellPrefs'
import { encodeFrame, decodeFrame, WS_MSG_DATA, WS_MSG_RESIZE, WS_MSG_CLOSE } from '../lib/terminal'
import './pages.css'
import './terminal.css'

const RECONNECT_BASE_MS = 1000
const RECONNECT_MAX_MS = 5000

// Shell choices per target OS. The backend maps these to an allowlist of
// absolute paths (ShellReq.Path) — the browser never sends a raw path.
const SHELL_CHOICES: Record<string, string[]> = {
  windows: ['auto', 'cmd', 'powershell', 'pwsh'],
  linux: ['auto', 'bash', 'sh', 'zsh'],
  darwin: ['auto', 'bash', 'sh', 'zsh'],
  freebsd: ['auto', 'sh'],
}

const SHELL_LABEL_KEY: Record<string, string> = {
  auto: 'terminal.shellAuto',
  cmd: 'terminal.shellCmd',
  powershell: 'terminal.shellPowershell',
  pwsh: 'terminal.shellPwsh',
  bash: 'terminal.shellBash',
  sh: 'terminal.shellSh',
  zsh: 'terminal.shellZsh',
}

export default function TerminalPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const containerRef = useRef<HTMLDivElement>(null)
  const [connected, setConnected] = useState(false)
  const [shellChoice, setShellChoice] = useState('auto')
  const [sessionOS, setSessionOS] = useState('')
  const [osReady, setOsReady] = useState(false)
  const termRef = useRef<Terminal | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const { t } = useTranslation()

  // Target OS decides which shells we offer (Windows: cmd/PowerShell, unix: sh
  // family) and restores the shell last used on that OS. Unknown OS -> show
  // every option; the backend falls back safely.
  useEffect(() => {
    let cancelled = false
    api
      .sessions()
      .then((res) => {
        if (cancelled) return
        const found = (res.sessions || []).find((s) => s.ID === id)
        if (found?.OS) {
          const os = found.OS.toLowerCase()
          setSessionOS(os)
          const saved = shellPrefFor(os)
          if (saved) setShellChoice(saved)
        }
      })
      .catch(() => {
        /* keep the generic list */
      })
      .finally(() => {
        // Connect only after the OS is known so a remembered shell does not
        // cause a throw-away first connection.
        if (!cancelled) setOsReady(true)
      })
    return () => {
      cancelled = true
    }
  }, [id])

  const shellChoices = SHELL_CHOICES[sessionOS] || ['auto', 'cmd', 'powershell', 'bash', 'sh']

  useEffect(() => {
    if (!containerRef.current) return
    if (!osReady) return
    const term = new Terminal({
      fontSize: 13,
      fontFamily: 'JetBrains Mono, Fira Code, Consolas, monospace',
      cursorBlink: true,
      theme: {
        background: '#0a0a0b',
        foreground: '#d5dae5',
        cursor: '#5e6ad2',
      },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(containerRef.current)
    const fitTerminal = () => {
      try {
        fit.fit()
      } catch {
        // container not laid out yet; retry on next frame
      }
    }
    fitTerminal()
    termRef.current = term
    fitRef.current = fit

    // Reconnect state. `stopped` flips on unmount so timers and in-flight
    // sockets are torn down; `attempts` drives exponential backoff.
    let stopped = false
    let attempts = 0
    let reconnectScheduled = false
    let reconnectTimer: number | undefined

    const sendResize = () => {
      if (!fitRef.current || !termRef.current) return
      try {
        fitRef.current.fit()
      } catch {
        return
      }
      const term = termRef.current
      if (
        term.cols > 0 &&
        term.rows > 0 &&
        !stopped &&
        wsRef.current &&
        wsRef.current.readyState === WebSocket.OPEN
      ) {
        wsRef.current.send(encodeFrame(WS_MSG_RESIZE, JSON.stringify({ cols: term.cols, rows: term.rows })))
      }
    }

    const scheduleReconnect = () => {
      if (stopped || reconnectScheduled) return
      reconnectScheduled = true
      setConnected(false)
      const delay = Math.min(RECONNECT_BASE_MS * 2 ** attempts, RECONNECT_MAX_MS)
      attempts += 1
      term.writeln(t('terminal.reconnecting'))
      reconnectTimer = window.setTimeout(connect, delay)
    }

    const connect = () => {
      if (stopped) return
      reconnectScheduled = false
      const ws = new WebSocket(wsUrl(`/ws/sessions/${id}/terminal?shell=${encodeURIComponent(shellChoice)}`))
      ws.binaryType = 'arraybuffer'
      wsRef.current = ws
      ws.onopen = () => {
        if (stopped) return
        attempts = 0
        setConnected(true)
        term.writeln(t('terminal.connectedMsg'))
        sendResize()
      }
      ws.onmessage = (e) => {
        if (stopped) return
        const frame = decodeFrame(e.data)
        if (!frame) return
        if (frame.type === WS_MSG_DATA) {
          term.write(frame.payload)
        } else if (frame.type === WS_MSG_CLOSE) {
          if (frame.payload.length > 0) {
            term.writeln(new TextDecoder().decode(frame.payload))
          }
          scheduleReconnect()
        }
      }
      ws.onclose = () => {
        if (stopped) return
        scheduleReconnect()
      }
      ws.onerror = () => {
        // onclose follows onerror; it handles the reconnect scheduling.
      }
    }

    const onData = (data: string) => {
      const ws = wsRef.current
      if (!stopped && ws && ws.readyState === WebSocket.OPEN)
        ws.send(encodeFrame(WS_MSG_DATA, data))
    }
    term.onData(onData)

    const onResize = sendResize
    window.addEventListener('resize', onResize)

    connect()
    sendResize()

    return () => {
      stopped = true
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer)
      window.removeEventListener('resize', onResize)
      if (wsRef.current) wsRef.current.close()
      term.dispose()
    }
  }, [id, shellChoice, osReady])

  return (
    <div className="page page-terminal">
      <div className="page-header">
        <div>
          <div className="page-title">{t('terminal.title')}</div>
          <div className="page-sub">{t('terminal.session', { id })}</div>
          <div className="form-hint warn-hint" style={{ marginTop: 8 }}>
            {t('terminal.shellWarn')}
          </div>
          <div className="form-hint" style={{ marginTop: 4 }}>
            {t('terminal.shellHint')}
          </div>
        </div>
        <div className="toolbar">
          <label className="terminal-shell">
            <span>{t('terminal.shell')}</span>
            <select
              value={shellChoice}
              onChange={(e) => {
                const next = e.target.value
                setShellChoice(next)
                rememberShellPref(sessionOS, next)
              }}
            >
              {shellChoices.map((c) => (
                <option key={c} value={c}>
                  {t(SHELL_LABEL_KEY[c] || c)}
                </option>
              ))}
            </select>
          </label>
          <span className={`badge ${connected ? 'green' : 'red'}`}>
            {connected ? t('terminal.connected') : t('terminal.disconnected')}
          </span>
          <button type="button" className="btn" onClick={() => navigate('/')}>
            {t('common.back')}
          </button>
        </div>
      </div>
      <div ref={containerRef} className="terminal-container" />
    </div>
  )
}

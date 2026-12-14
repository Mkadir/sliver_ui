import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { ConnectionProvider, useConnection } from '../connection'
import { api } from '../api'

vi.mock('../api', () => ({
  api: {
    info: vi.fn(),
    overview: vi.fn(),
  },
}))

const mockedApi = vi.mocked(api)

function Probe() {
  const { connected, state, attempts, lastError, version, counts, ready } = useConnection()
  return (
    <div>
      <span data-testid="connected">{String(connected)}</span>
      <span data-testid="state">{state}</span>
      <span data-testid="attempts">{String(attempts)}</span>
      <span data-testid="last-error">{lastError}</span>
      <span data-testid="version">{version}</span>
      <span data-testid="ready">{String(ready)}</span>
      <span data-testid="count-sessions">{counts.sessions}</span>
    </div>
  )
}

function renderProvider(interval?: number) {
  return render(
    <ConnectionProvider interval={interval}>
      <Probe />
    </ConnectionProvider>,
  )
}

describe('ConnectionProvider', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('marks the app connected and exposes counts once info resolves', async () => {
    mockedApi.info.mockResolvedValue({ connected: true, version: '1.15.16' })
    mockedApi.overview.mockResolvedValue({
      counts: { sessions: 3, beacons: 2, jobs: 1, builders: 0, socks: 0 },
    })

    const view = renderProvider()
    await waitFor(() => expect(screen.getByTestId('ready').textContent).toBe('true'))
    expect(screen.getByTestId('connected').textContent).toBe('true')
    expect(screen.getByTestId('version').textContent).toBe('1.15.16')
    expect(screen.getByTestId('count-sessions').textContent).toBe('3')
    view.unmount()
  })

  it('does not fetch overview when the server is unreachable', async () => {
    mockedApi.info.mockResolvedValue({ connected: false, version: '' })

    const view = renderProvider()
    await waitFor(() => expect(screen.getByTestId('ready').textContent).toBe('true'))
    expect(screen.getByTestId('connected').textContent).toBe('false')
    expect(mockedApi.overview).not.toHaveBeenCalled()
    view.unmount()
  })

  it('stays connected even when overview collection fails', async () => {
    mockedApi.info.mockResolvedValue({ connected: true, version: '1.15.16' })
    mockedApi.overview.mockRejectedValue(new Error('overview timed out'))

    const view = renderProvider()
    await waitFor(() => expect(screen.getByTestId('ready').textContent).toBe('true'))
    expect(screen.getByTestId('connected').textContent).toBe('true')
    expect(screen.getByTestId('count-sessions').textContent).toBe('0')
    view.unmount()
  })

  it('stays disconnected when info rejects', async () => {
    mockedApi.info.mockRejectedValue(new Error('connection refused'))

    const view = renderProvider()
    await waitFor(() => expect(screen.getByTestId('ready').textContent).toBe('true'))
    expect(screen.getByTestId('connected').textContent).toBe('false')
    expect(mockedApi.overview).not.toHaveBeenCalled()
    view.unmount()
  })

  it('exposes the reconnecting state and keeps the last counts', async () => {
    mockedApi.info.mockResolvedValueOnce({ connected: true, version: '1.7.3' } as never)
    mockedApi.overview.mockResolvedValue({
      counts: { sessions: 4, beacons: 0, jobs: 0, builders: 0, socks: 0 },
    })
    const view = renderProvider(10)
    await waitFor(() => expect(screen.getByTestId('count-sessions').textContent).toBe('4'))
    expect(screen.getByTestId('state').textContent).toBe('connected')

    // Teamserver restart: the backend supervisor reports reconnecting.
    mockedApi.info.mockResolvedValue({
      connected: false,
      state: 'reconnecting',
      attempts: 2,
      error: 'rpc error: code = Unavailable',
      version: '',
    } as never)
    await waitFor(() => expect(screen.getByTestId('state').textContent).toBe('reconnecting'), {
      timeout: 2000,
    })
    expect(screen.getByTestId('connected').textContent).toBe('false')
    expect(screen.getByTestId('attempts').textContent).toBe('2')
    expect(screen.getByTestId('last-error').textContent).toContain('Unavailable')
    // Counts stay on screen (stale) instead of flashing to zero mid-reconnect.
    expect(screen.getByTestId('count-sessions').textContent).toBe('4')
    view.unmount()
  })

  it('clears counts when the operator really is disconnected', async () => {
    mockedApi.info.mockResolvedValueOnce({ connected: true, version: '1.7.3' } as never)
    mockedApi.overview.mockResolvedValue({
      counts: { sessions: 4, beacons: 0, jobs: 0, builders: 0, socks: 0 },
    })
    const view = renderProvider(10)
    await waitFor(() => expect(screen.getByTestId('count-sessions').textContent).toBe('4'))

    mockedApi.info.mockResolvedValue({ connected: false, state: 'disconnected', version: '' } as never)
    await waitFor(() => expect(screen.getByTestId('state').textContent).toBe('disconnected'), {
      timeout: 2000,
    })
    expect(screen.getByTestId('count-sessions').textContent).toBe('0')
    view.unmount()
  })
})

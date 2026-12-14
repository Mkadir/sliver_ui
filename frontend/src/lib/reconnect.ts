/**
 * Exponential backoff for reconnect loops: `base * 2^attempt`, capped at `max`.
 * Shared by the terminal, the events WebSocket and the connection poller so they
 * all behave the same way when the teamserver restarts.
 */
export function backoffDelay(attempt: number, baseMs = 1000, maxMs = 15000): number {
  if (!Number.isFinite(attempt) || attempt < 0) return baseMs
  return Math.min(baseMs * 2 ** attempt, maxMs)
}

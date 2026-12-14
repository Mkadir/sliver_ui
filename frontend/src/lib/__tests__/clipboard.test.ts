import { afterEach, describe, expect, it, vi } from 'vitest'
import { copyText } from '../clipboard'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('copyText', () => {
  it('uses navigator.clipboard when available', async () => {
    const writeText = vi.fn(async () => {})
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    await copyText('hello')
    expect(writeText).toHaveBeenCalledWith('hello')
  })

  // Plain-HTTP LAN access has no navigator.clipboard (not a secure context).
  it('falls back to a hidden textarea + execCommand', async () => {
    vi.stubGlobal('navigator', {})
    const exec = vi.fn(() => true)
    ;(document as unknown as { execCommand: typeof exec }).execCommand = exec
    await copyText('abc')
    expect(exec).toHaveBeenCalledWith('copy')
    expect(document.querySelectorAll('textarea').length).toBe(0)
  })

  it('rejects when neither path is available', async () => {
    vi.stubGlobal('navigator', {})
    ;(document as unknown as { execCommand?: unknown }).execCommand = undefined
    await expect(copyText('abc')).rejects.toThrow(/clipboard unavailable/)
    expect(document.querySelectorAll('textarea').length).toBe(0)
  })
})

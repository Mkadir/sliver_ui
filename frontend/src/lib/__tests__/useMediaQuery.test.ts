import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { useMediaQuery } from '../useMediaQuery'

type Listener = (e: MediaQueryListEvent) => void

function installMatchMedia(matches: boolean) {
  const listeners = new Set<Listener>()
  window.matchMedia = vi.fn().mockImplementation((query: string) => ({
    matches,
    media: query,
    onchange: null,
    addEventListener: (_: string, l: Listener) => listeners.add(l),
    removeEventListener: (_: string, l: Listener) => listeners.delete(l),
    addListener: (l: Listener) => listeners.add(l),
    removeListener: (l: Listener) => listeners.delete(l),
    dispatchEvent: () => true,
  }))
  return {
    listeners,
    emit: (next: boolean) => {
      act(() => {
        listeners.forEach((l) => l({ matches: next } as MediaQueryListEvent))
      })
    },
  }
}

describe('useMediaQuery', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('returns the initial match state', () => {
    installMatchMedia(true)
    const { result } = renderHook(() => useMediaQuery('(max-width: 1100px)'))
    expect(result.current).toBe(true)
  })

  it('reacts to media query changes', () => {
    const mm = installMatchMedia(false)
    const { result } = renderHook(() => useMediaQuery('(max-width: 1100px)'))
    expect(result.current).toBe(false)
    mm.emit(true)
    expect(result.current).toBe(true)
  })

  it('is false when matchMedia is unavailable (jsdom default)', () => {
    // @ts-expect-error deliberately removing the API
    delete window.matchMedia
    const { result } = renderHook(() => useMediaQuery('(max-width: 1100px)'))
    expect(result.current).toBe(false)
  })
})

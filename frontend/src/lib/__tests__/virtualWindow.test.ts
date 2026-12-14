import { describe, it, expect } from 'vitest'
import { virtualWindow } from '../virtualWindow'

describe('virtualWindow', () => {
  it('renders everything when the list fits the viewport', () => {
    const w = virtualWindow(10, 37, 0, 600)
    expect(w.start).toBe(0)
    expect(w.end).toBe(10)
    expect(w.topPad).toBe(0)
    expect(w.bottomPad).toBe(0)
  })

  it('bounds the DOM for huge directories', () => {
    const count = 50_000
    const w = virtualWindow(count, 37, 0, 600, 8)
    expect(w.end - w.start).toBeLessThanOrEqual(Math.ceil(600 / 37) + 8 + 1)
    expect(w.bottomPad).toBe((count - w.end) * 37)
  })

  it('follows the scroll position and keeps overscan on both sides', () => {
    const w = virtualWindow(1000, 40, 4000, 400, 5)
    // 4000/40 = row 100 -> start 95, visible 10 rows + 5 overscan
    expect(w.start).toBe(95)
    expect(w.end).toBe(115)
    expect(w.topPad).toBe(95 * 40)
    expect(w.bottomPad).toBe((1000 - 115) * 40)
  })

  it('clamps at the end of the list', () => {
    const w = virtualWindow(100, 40, 10_000, 400, 5)
    expect(w.start).toBeLessThan(w.end)
    expect(w.end).toBe(100)
    expect(w.bottomPad).toBe(0)
  })

  it('handles empty input and bogus numbers', () => {
    expect(virtualWindow(0, 37, 0, 600)).toEqual({ start: 0, end: 0, topPad: 0, bottomPad: 0 })
    expect(virtualWindow(-5, 37, 0, 600)).toEqual({ start: 0, end: 0, topPad: 0, bottomPad: 0 })
    const z = virtualWindow(10, 0, 0, 0)
    expect(z.start).toBe(0)
    expect(z.end).toBe(10)
  })
})

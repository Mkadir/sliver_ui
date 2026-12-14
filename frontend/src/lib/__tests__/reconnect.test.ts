import { describe, it, expect } from 'vitest'
import { backoffDelay } from '../reconnect'

describe('backoffDelay', () => {
  it('doubles from the base and caps at max', () => {
    expect(backoffDelay(0, 1000, 15000)).toBe(1000)
    expect(backoffDelay(1, 1000, 15000)).toBe(2000)
    expect(backoffDelay(3, 1000, 15000)).toBe(8000)
    expect(backoffDelay(4, 1000, 15000)).toBe(15000)
    expect(backoffDelay(20, 1000, 15000)).toBe(15000)
  })

  it('is defensive about bogus attempt counters', () => {
    expect(backoffDelay(-1, 500, 5000)).toBe(500)
    expect(backoffDelay(Number.NaN, 500, 5000)).toBe(500)
  })
})

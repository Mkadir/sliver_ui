import { describe, it, expect } from 'vitest'
import { stealthPreset } from '../implantPresets'

describe('stealthPreset', () => {
  it('enables obfuscation + polymorphism and never debug', () => {
    const p = stealthPreset()
    expect(p.obfuscate).toBe(true)
    expect(p.polymorph).toBe(true)
    expect(p.debug).toBe(false)
  })

  it('keeps a jittered reconnect interval for stable comms', () => {
    const p = stealthPreset()
    expect(Number(p.interval)).toBeGreaterThan(0)
    expect(Number(p.jitter)).toBeGreaterThan(0)
    expect(Number(p.jitter)).toBeLessThan(50)
  })
})

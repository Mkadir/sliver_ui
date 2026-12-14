import { describe, it, expect, beforeEach } from 'vitest'
import { featureEnabled, resetImplantProfileCache } from '../useImplantProfile'
import type { ImplantFeatureProfile } from '../types'

const lite: ImplantFeatureProfile = {
  profile: 'lite',
  trim: true,
  features: { wasm: false, ssh: false, screenshot: false, assembly: false, extensions: false, tunnels: false, pivots: false },
}

describe('featureEnabled', () => {
  beforeEach(() => resetImplantProfileCache())

  it('treats an unknown profile as fully enabled', () => {
    expect(featureEnabled(null, 'wasm')).toBe(true)
    expect(featureEnabled(undefined as unknown as ImplantFeatureProfile | null, 'pivots')).toBe(true)
  })

  it('follows the lite profile', () => {
    expect(featureEnabled(lite, 'wasm')).toBe(false)
    expect(featureEnabled(lite, 'tunnels')).toBe(false)
    expect(featureEnabled(lite, 'pivots')).toBe(false)
  })

  it('enables features missing from the map (forward compatibility)', () => {
    const partial = { profile: 'lite', trim: true, features: { wasm: false } } as ImplantFeatureProfile
    expect(featureEnabled(partial, 'ssh')).toBe(true)
    expect(featureEnabled(partial, 'wasm')).toBe(false)
  })

  it('enables everything in the full profile', () => {
    const full: ImplantFeatureProfile = {
      profile: 'full',
      trim: false,
      features: { wasm: true, ssh: true, screenshot: true, assembly: true, extensions: true, tunnels: true, pivots: true },
    }
    for (const f of Object.keys(full.features)) {
      expect(featureEnabled(full, f)).toBe(true)
    }
  })
})

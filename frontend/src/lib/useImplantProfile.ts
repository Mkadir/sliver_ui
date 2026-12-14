import { useEffect, useState } from 'react'
import { api } from './api'
import type { ImplantFeatureProfile } from './types'

/**
 * Feature profile of the running teamserver (`/api/config/implant-profile`).
 *
 * The gRPC protocol is identical between the lite and full teamserver images, so
 * the client cannot detect the profile any other way: the operator sets
 * SLIVER_IMPLANT_PROFILE next to the teamserver image and the UI greys out the
 * surfaces whose backing code the lite profile compiles out.
 *
 * The result is cached for the session (one request, survives navigation).
 */
let cached: ImplantFeatureProfile | null = null
let pending: Promise<ImplantFeatureProfile | null> | null = null

/** Test helper: forget the cached profile (and any in-flight request). */
export function resetImplantProfileCache(): void {
  cached = null
  pending = null
}

/**
 * True unless the profile explicitly disables the feature. An unknown profile
 * (fetch failed, old backend) leaves every surface enabled: never block an
 * operator because a status call failed.
 */
export function featureEnabled(profile: ImplantFeatureProfile | null, feature: string): boolean {
  if (!profile || !profile.features) return true
  return profile.features[feature] !== false
}

export function useImplantProfile(): ImplantFeatureProfile | null {
  const [profile, setProfile] = useState<ImplantFeatureProfile | null>(cached)

  useEffect(() => {
    if (cached) {
      setProfile(cached)
      return
    }
    if (!pending) {
      pending = api.implantProfile().catch(() => null)
    }
    let alive = true
    const current = pending
    current.then((p) => {
      if (p) cached = p
      if (alive) setProfile(p)
    })
    return () => {
      alive = false
      // Drop the in-flight handle so a failed/settled request can retry later.
      if (pending === current) pending = null
    }
  }, [])

  return profile
}

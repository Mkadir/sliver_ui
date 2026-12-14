import { describe, it, expect, beforeEach } from 'vitest'
import { formatBytes, implantSizeFor, rememberImplantSize } from '../artifactSize'

describe('formatBytes', () => {
  it('formats bytes, KB and MB', () => {
    expect(formatBytes(undefined)).toBe('—')
    expect(formatBytes(0)).toBe('—')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(3 * 1024 * 1024)).toBe('3.0 MB')
    expect(formatBytes(12.5 * 1024 * 1024)).toBe('12.5 MB')
  })
})

describe('rememberImplantSize', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('stores a size per build name and ignores empty input', () => {
    rememberImplantSize('a.exe', 1048576)
    expect(implantSizeFor('a.exe')).toBe(1048576)
    rememberImplantSize('a.exe', 0)
    expect(implantSizeFor('a.exe')).toBe(1048576)
    rememberImplantSize('', 123)
    expect(implantSizeFor('')).toBeUndefined()
    expect(implantSizeFor('missing')).toBeUndefined()
  })
})

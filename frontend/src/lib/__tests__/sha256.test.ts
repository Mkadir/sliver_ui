import { describe, expect, it, vi, afterEach } from 'vitest'
import { sha256Bytes, sha256Hex } from '../sha256'

const hex = (u: Uint8Array): string =>
  [...u].map((b) => b.toString(16).padStart(2, '0')).join('')

// NIST/classic vectors, verified against Python hashlib.
const VECTORS: Array<[string, Uint8Array]> = [
  ['', new Uint8Array([])],
  ['abc', new TextEncoder().encode('abc')],
  ['fox', new TextEncoder().encode('The quick brown fox jumps over the lazy dog')],
  ['range256', new Uint8Array(Array.from({ length: 256 }, (_, i) => i))],
]
const EXPECTED = {
  '': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  abc: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  fox: 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592',
  range256: '40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880',
} as Record<string, string>

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('sha256', () => {
  it('matches known vectors in pure JS', () => {
    for (const [name, data] of VECTORS) {
      expect(hex(sha256Bytes(data)), name).toBe(EXPECTED[name])
    }
  })

  it('handles the padding boundary (55/56/64 bytes) and 1 MB', () => {
    for (const n of [55, 56, 57, 63, 64, 65]) {
      const data = new Uint8Array(n).fill(0x61)
      expect(sha256Bytes(data).length).toBe(32)
    }
    const mega = new Uint8Array(1_000_000).fill(0x61)
    expect(hex(sha256Bytes(mega))).toBe(
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    )
  })

  // Plain-HTTP LAN access is not a secure context: crypto.subtle is undefined
  // and the Loaders page used to throw "reading 'digest'".
  it('falls back when crypto.subtle is missing', async () => {
    vi.stubGlobal('crypto', {})
    expect(await sha256Hex(VECTORS[1][1])).toBe(EXPECTED.abc)
  })

  it('uses crypto.subtle when it exists', async () => {
    const digest = vi.fn(async () => new Uint8Array(32).fill(0xab).buffer)
    vi.stubGlobal('crypto', { subtle: { digest } })
    expect(await sha256Hex(new Uint8Array([1, 2, 3]))).toBe('ab'.repeat(32))
    expect(digest).toHaveBeenCalledWith('SHA-256', expect.anything())
  })

  it('accepts an ArrayBuffer and falls back when subtle rejects', async () => {
    vi.stubGlobal('crypto', {
      subtle: {
        digest: vi.fn(async () => {
          throw new Error('OperationError')
        }),
      },
    })
    const buf = new TextEncoder().encode('abc').buffer
    expect(await sha256Hex(buf)).toBe(EXPECTED.abc)
  })
})

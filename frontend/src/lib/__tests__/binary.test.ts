import { describe, it, expect } from 'vitest'
import { gzipBytes, gzName } from '../binary'

describe('gzName', () => {
  it('appends .gz once and strips directories', () => {
    expect(gzName('implant.exe')).toBe('implant.exe.gz')
    expect(gzName('build/implant.exe')).toBe('implant.exe.gz')
    expect(gzName('implant.exe.gz')).toBe('implant.exe.gz')
  })
})

describe('gzipBytes', () => {
  it('returns the same bytes when CompressionStream is unavailable', async () => {
    const original = globalThis.CompressionStream
    // jsdom/older runtimes have no CompressionStream: the download must not fail.
    delete (globalThis as { CompressionStream?: unknown }).CompressionStream
    try {
      const data = new Uint8Array([1, 2, 3, 4])
      const out = await gzipBytes(data)
      expect(Array.from(out)).toEqual([1, 2, 3, 4])
    } finally {
      if (original) (globalThis as { CompressionStream?: unknown }).CompressionStream = original
    }
  })

  it('round-trips through gzip when the platform supports it', async () => {
    if (typeof globalThis.CompressionStream !== 'function' || typeof globalThis.DecompressionStream !== 'function') {
      return
    }
    const text = new TextEncoder().encode('sliver-ui gzip roundtrip '.repeat(64))
    const packed = await gzipBytes(text)
    expect(packed.byteLength).toBeGreaterThan(0)
    expect(packed.byteLength).toBeLessThan(text.byteLength)
    const copy = new Uint8Array(packed.byteLength)
    copy.set(packed)
    const source = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        controller.enqueue(copy)
        controller.close()
      },
    })
    const stream = source.pipeThrough(
      new DecompressionStream('gzip') as unknown as ReadableWritablePair<
        Uint8Array<ArrayBuffer>,
        Uint8Array<ArrayBuffer>
      >,
    )
    const plain = new Uint8Array(await new Response(stream).arrayBuffer())
    expect(new TextDecoder().decode(plain)).toBe(new TextDecoder().decode(text))
  })
})

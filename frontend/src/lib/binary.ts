export function base64ToBytes(b64: string): ArrayBuffer {
  // Strip whitespace/newlines some proxies insert into JSON strings.
  const clean = b64.replace(/\s/g, '')
  const binary = atob(clean)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

export function triggerDownload(name: string, bytes: ArrayBuffer | Uint8Array) {
  // Copy into a standalone Uint8Array so Blob never sees a SharedArrayBuffer view.
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const copy = new Uint8Array(src.byteLength)
  copy.set(src)
  const blob = new Blob([copy], { type: 'application/octet-stream' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name.split(/[\\/]/).pop() || name
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

/**
 * Gzip an artifact for delivery (the implant itself is unchanged; only the drop
 * is smaller). Uses the platform `CompressionStream` (Chrome/Edge 80+, Firefox
 * 113+, Safari 16.4+); when unavailable the bytes are returned unchanged so the
 * download still works.
 */
export async function gzipBytes(bytes: ArrayBuffer | Uint8Array): Promise<Uint8Array> {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const ctor = (globalThis as { CompressionStream?: typeof CompressionStream }).CompressionStream
  // jsdom implements Blob without .stream(), so build the source stream directly.
  if (typeof ctor !== 'function' || typeof ReadableStream !== 'function' || typeof Response !== 'function') {
    return src
  }
  try {
    // Copy so the stream never sees a SharedArrayBuffer-backed view.
    const copy = new Uint8Array(src.byteLength)
    copy.set(src)
    const source = new ReadableStream<BufferSource>({
      start(controller) {
        controller.enqueue(copy)
        controller.close()
      },
    })
    const packed = source.pipeThrough(new ctor('gzip') as unknown as ReadableWritablePair<BufferSource, BufferSource>)
    return new Uint8Array(await new Response(packed as ReadableStream<Uint8Array>).arrayBuffer())
  } catch {
    return src
  }
}

/** `implant.exe` -> `implant.exe.gz` (idempotent). */
export function gzName(name: string): string {
  const base = name.split(/[\\/]/).pop() || name
  return base.endsWith('.gz') ? base : `${base}.gz`
}

export function bytesToText(b64: string): string {
  try {
    const buf = base64ToBytes(b64)
    return new TextDecoder('utf-8', { fatal: false }).decode(buf)
  } catch {
    return b64
  }
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

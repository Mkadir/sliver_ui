// Builds desktop/assets/icon.ico (Windows) from PNG renders of the app icon.
// ICO entries hold PNG payloads (supported since Windows Vista), so no
// ImageMagick is needed. Usage:
//   node desktop/scripts/make-ico.mjs <source.png> desktop/assets/icon.ico
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const [, , src, out] = process.argv
if (!src || !out) {
  console.error('usage: make-ico.mjs <source.png> <out.ico>')
  process.exit(2)
}

const sizes = [256, 128, 64, 48, 32, 16]
const work = mkdtempSync(join(tmpdir(), 'ico-'))
const pngs = []
for (const size of sizes) {
  const png = join(work, `icon-${size}.png`)
  execFileSync('sips', ['-z', String(size), String(size), src, '--out', png], { stdio: 'ignore' })
  pngs.push(readFileSync(png))
}

// ICONDIR (6 bytes) + ICONDIRENTRY * n (16 bytes each) + payloads.
const header = Buffer.alloc(6)
header.writeUInt16LE(0, 0) // reserved
header.writeUInt16LE(1, 2) // type: icon
header.writeUInt16LE(sizes.length, 4)

const entries = []
let offset = 6 + sizes.length * 16
for (let i = 0; i < sizes.length; i++) {
  const entry = Buffer.alloc(16)
  const dim = sizes[i] === 256 ? 0 : sizes[i] // 0 means 256
  entry.writeUInt8(dim, 0)
  entry.writeUInt8(dim, 1)
  entry.writeUInt8(0, 2) // palette
  entry.writeUInt8(0, 3) // reserved
  entry.writeUInt16LE(1, 4) // color planes
  entry.writeUInt16LE(32, 6) // bits per pixel
  entry.writeUInt32LE(pngs[i].length, 8)
  entry.writeUInt32LE(offset, 12)
  entries.push(entry)
  offset += pngs[i].length
}

writeFileSync(out, Buffer.concat([header, ...entries, ...pngs]))
rmSync(work, { recursive: true, force: true })
console.log(`wrote ${out} (${sizes.join(', ')} px)`)

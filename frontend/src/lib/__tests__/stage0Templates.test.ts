import { describe, it, expect } from 'vitest'
import {
  STAGE0_DEFAULT_URL,
  STAGE0_LANGS,
  stage0Filename,
  stage0Template,
} from '../stage0Templates'

const URL_A = 'https://cdn.example.com/update.woff'
const KEY = '00112233445566778899aabbccddeeff'
const IV = '0102030405060708090a0b0c0d0e0f10'

describe('stage0Template', () => {
  it('interpolates the URL into every language', () => {
    for (const lang of STAGE0_LANGS) {
      const src = stage0Template(lang, { url: URL_A })
      expect(src, lang).toContain(URL_A)
      // No unresolved placeholders from copy/paste templates.
      expect(src, lang).not.toContain('{{')
      expect(src, lang).not.toContain('undefined')
    }
  })

  it('falls back to the documented default URL when empty', () => {
    expect(stage0Template('powershell', { url: '   ' })).toContain(STAGE0_DEFAULT_URL)
  })

  it('adds AES decryption only when a key is given', () => {
    // Sliver prepends the random IV and uses the raw ASCII key (16/24/32 bytes).
    const psKey = stage0Template('powershell', { url: URL_A, aesKey: KEY, aesIv: IV })
    expect(psKey).toContain(`GetBytes('${KEY}')`)
    expect(psKey).toContain('$iv = [byte[]]$buf[0..15]')
    expect(psKey).not.toContain('FromHexString')
    expect(stage0Template('powershell', { url: URL_A })).toContain('not AES-encrypted')

    const csKey = stage0Template('csharp', { url: URL_A, aesKey: KEY, aesIv: IV })
    expect(csKey).toContain(`Encoding.UTF8.GetBytes("${KEY}")`)
    expect(csKey).toContain('Buffer.BlockCopy(buf, 0, iv, 0, 16)')
    expect(csKey).toContain('aes.Mode = CipherMode.CBC;')

    const goKey = stage0Template('go', { url: URL_A, aesKey: KEY, aesIv: IV })
    expect(goKey).toContain(`aes.NewCipher([]byte("${KEY}"))`)
    expect(goKey).toContain('ivb := payload[:aes.BlockSize]')
    expect(goKey).toContain('cipher.NewCBCDecrypter')

    const bashKey = stage0Template('bash', { url: URL_A, aesKey: KEY, aesIv: IV })
    expect(bashKey).toContain(`printf %s '${KEY}' | xxd -p`)
    expect(bashKey).toContain('head -c 16')
    expect(bashKey).toContain('tail -c +17')
    expect(bashKey).toContain('openssl enc -d -aes-128-cbc')
  })

  it('keeps the execution primitive per platform', () => {
    expect(stage0Template('powershell', { url: URL_A })).toContain('VirtualAlloc')
    expect(stage0Template('csharp', { url: URL_A })).toContain('CreateThread')
    const go = stage0Template('go', { url: URL_A })
    expect(go).toContain('//go:build windows && amd64')
    expect(go).toContain('procCreateThread')
    const bash = stage0Template('bash', { url: URL_A })
    expect(bash).toContain('curl -fsSL')
    expect(bash).toContain('exec "$tmp"')
  })

  it('reads the IV from the payload instead of the form field', () => {
    // util.PreludeEncrypt prepends the random IV; the operator IV is not used.
    const ps = stage0Template('powershell', { url: URL_A, aesKey: KEY, aesIv: IV })
    expect(ps).toContain('$iv = [byte[]]$buf[0..15]')
    expect(ps).not.toContain(IV)
  })

  it('names the output file per language', () => {
    expect(stage0Filename('powershell')).toBe('stage0.ps1')
    expect(stage0Filename('csharp')).toBe('stage0.cs')
    expect(stage0Filename('go')).toBe('stage0.go')
    expect(stage0Filename('bash')).toBe('stage0.sh')
  })
})

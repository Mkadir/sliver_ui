import { describe, it, expect, beforeEach } from 'vitest'
import { shellPrefFor, rememberShellPref, clearShellPrefs } from '../shellPrefs'

describe('shellPrefs', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('remembers a valid shell per OS', () => {
    expect(shellPrefFor('windows')).toBeUndefined()
    rememberShellPref('windows', 'powershell')
    expect(shellPrefFor('windows')).toBe('powershell')
    expect(shellPrefFor('Windows')).toBe('powershell')
    expect(shellPrefFor('linux')).toBeUndefined()
    rememberShellPref('linux', 'bash')
    expect(shellPrefFor('linux')).toBe('bash')
    expect(shellPrefFor('windows')).toBe('powershell')
  })

  it('ignores shells that do not belong to the OS and unknown OSes', () => {
    rememberShellPref('windows', 'bash')
    expect(shellPrefFor('windows')).toBeUndefined()
    rememberShellPref('linux', 'powershell')
    expect(shellPrefFor('linux')).toBeUndefined()
    rememberShellPref('solaris', 'sh')
    expect(shellPrefFor('solaris')).toBeUndefined()
  })

  it('ignores a stale value stored by hand', () => {
    localStorage.setItem('sliverui-terminal-shell', JSON.stringify({ windows: 'evil.exe' }))
    expect(shellPrefFor('windows')).toBeUndefined()
  })

  it('clears prefs', () => {
    rememberShellPref('darwin', 'zsh')
    clearShellPrefs()
    expect(shellPrefFor('darwin')).toBeUndefined()
  })
})

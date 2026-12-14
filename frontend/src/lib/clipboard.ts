// Clipboard helper that also works outside a secure context.
//
// navigator.clipboard is undefined on plain-HTTP LAN access (not a secure
// context), so copy buttons threw "Cannot read properties of undefined
// (reading 'writeText')". Fall back to a hidden textarea + execCommand.
export async function copyText(text: string): Promise<void> {
  const value = text ?? ''
  const clip = navigator.clipboard
  if (clip && typeof clip.writeText === 'function') {
    await clip.writeText(value)
    return
  }
  const area = document.createElement('textarea')
  area.value = value
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.top = '-1000px'
  area.style.opacity = '0'
  document.body.appendChild(area)
  try {
    area.select()
    const ok = typeof document.execCommand === 'function' && document.execCommand('copy')
    if (!ok) {
      throw new Error('clipboard unavailable: select the text and copy manually')
    }
  } finally {
    document.body.removeChild(area)
  }
}

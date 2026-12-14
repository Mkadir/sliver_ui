/**
 * One-click "stealth" profile for the generate form.
 *
 * Why these flags:
 * - `obfuscate` (garble `-tiny`): removes the plain Go symbol table, so
 *   `strings` / YARA cannot read `package.Func` names. Costs ~0.7 MB and more
 *   teamserver RAM, so it stays an explicit choice.
 * - `polymorph`: per-build module path + export names (already server-side, this
 *   keeps the UI honest about it).
 * - `debug: false`: a debug implant is 19 MB and logs verbosely — never ship it.
 * - `jitter`: reconnect/beacon jitter keeps the timing pattern from being a
 *   signature, and reduces thundering-herd reconnects after a teamserver restart.
 */
export interface StealthPreset {
  obfuscate: boolean
  polymorph: boolean
  debug: boolean
  interval: string
  jitter: string
}

export function stealthPreset(): StealthPreset {
  return {
    obfuscate: true,
    polymorph: true,
    debug: false,
    interval: '60',
    jitter: '20',
  }
}

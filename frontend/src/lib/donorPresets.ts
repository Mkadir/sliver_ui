// Donor presets for "Spoof PE metadata": boring, signed Windows binaries whose
// version info / manifest / icon make a generated loader look like an updater.
//
// The bytes are NOT bundled (licensing + they must match the target OS build):
// copy the file from a lab VM of the same Windows version and upload it. What
// matters is the metadata, not the code — only the .rsrc is cloned.
export interface DonorPreset {
  path: string
  label: string
  why: string
}

export const DONOR_PRESETS: DonorPreset[] = [
  {
    path: 'C:\\Windows\\System32\\WindowsPackageManagerServer.exe',
    label: 'WindowsPackageManagerServer.exe',
    why: 'updater-shaped name, Microsoft-signed, asInvoker manifest, ships on Win11',
  },
  {
    path: 'C:\\Windows\\System32\\MoUsoCoreWorker.exe',
    label: 'MoUsoCoreWorker.exe',
    why: 'Windows Update worker: "Update" description + plausible icon',
  },
  {
    path: 'C:\\Windows\\System32\\smartscreen.exe',
    label: 'smartscreen.exe',
    why: 'security-looking metadata, asInvoker, present on every Win10/11',
  },
  {
    path: 'C:\\Windows\\System32\\DeviceCensus.exe',
    label: 'DeviceCensus.exe',
    why: 'telemetry helper: small, unsigned-free metadata, boring description',
  },
  {
    path: 'C:\\Windows\\System32\\backgroundTaskHost.exe',
    label: 'backgroundTaskHost.exe',
    why: 'generic background host — matches a loader that starts and stays quiet',
  },
]

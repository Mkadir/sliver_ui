'use strict'

// Sliver UI — desktop shell.
//
// The operator console is the existing web UI, served by the bundled Go binary
// on 127.0.0.1 (UI + API + WebSocket in one process). This shell only starts
// that process, opens a window on it, and wires native behaviour: downloads to
// ~/Downloads, profile import, external links in the default browser, window
// state, crash recovery. No Node access is exposed to the page.

const {
  app,
  BrowserWindow,
  Menu,
  Notification,
  dialog,
  nativeImage,
  screen,
  session,
  shell,
} = require('electron')
const fs = require('node:fs')
const path = require('node:path')

const { Backend } = require('./lib/backend')

const APP_NAME = 'Sliver UI'
const REPO_URL = 'https://github.com/Mkadir/sliver_ui'
const isDev = !app.isPackaged

app.setName(APP_NAME)

// Portable/test use: keep the whole data dir somewhere else.
if (process.env.SLIVER_UI_USERDATA) {
  app.setPath('userData', path.resolve(process.env.SLIVER_UI_USERDATA))
}

// Trim Chromium's background chatter; nothing here touches loopback traffic.
for (const flag of [
  'disable-background-networking',
  'disable-component-update',
  'disable-domain-reliability',
  'disable-default-apps',
  'disable-gpu-shader-disk-cache',
]) {
  app.commandLine.appendSwitch(flag)
}
app.commandLine.appendSwitch(
  'disable-features',
  ['Translate', 'MediaSessionService', 'HardwareMediaKeyHandling', 'InterestFeedContentSuggestions'].join(','),
)

// AppImage runs on distros where Chromium's SUID/userns sandbox is blocked
// (Ubuntu 24.04 AppArmor). The window only loads 127.0.0.1, so dropping the OS
// sandbox there is the usual trade-off; SLIVER_UI_SANDBOX=1 opts back in.
if (process.platform === 'linux' && process.env.APPIMAGE && process.env.SLIVER_UI_SANDBOX !== '1') {
  app.commandLine.appendSwitch('no-sandbox')
}

if (!app.requestSingleInstanceLock()) {
  app.quit()
  process.exit(0)
}

let win = null
let backend = null
let quitting = false
let restarting = false

const userData = app.getPath('userData')
const dataDir = path.join(userData, 'data')
const profilesDir = path.join(userData, 'configs')
const logsDir = path.join(userData, 'logs')
const logFile = path.join(logsDir, 'backend.log')
const stateFile = path.join(userData, 'window-state.json')

function ensureDir(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true })
  } catch {
    /* best effort */
  }
}

function resolveBackendBinary() {
  const candidates = []
  if (process.env.SLIVER_UI_BIN) candidates.push(process.env.SLIVER_UI_BIN)
  if (app.isPackaged) {
    candidates.push(
      path.join(process.resourcesPath, 'bin', process.platform === 'win32' ? 'sliver-ui.exe' : 'sliver-ui'),
    )
  }
  // Development: the binary built by `make build` at the repo root.
  candidates.push(path.join(__dirname, '..', process.platform === 'win32' ? 'sliver-ui.exe' : 'sliver-ui'))
  for (const c of candidates) {
    try {
      if (c && fs.statSync(c).isFile()) return c
    } catch {
      /* keep looking */
    }
  }
  return null
}

function profileDirs() {
  const dirs = [profilesDir]
  const home = app.getPath('home')
  if (home) dirs.push(path.join(home, '.sliver-client', 'configs'))
  return dirs
}

function listProfiles() {
  const out = []
  for (const dir of profileDirs()) {
    let entries = []
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const e of entries) {
      if (e.isFile() && e.name.endsWith('.json')) out.push(e.name.replace(/\.json$/, ''))
    }
  }
  return [...new Set(out)]
}

// Auto-connect when exactly one operator profile is available (the common
// desktop case: drop your profile JSON once, open the app, it is connected).
function pickProfile() {
  if (process.env.SLIVER_UI_NO_AUTO_PROFILE === '1') return ''
  const profiles = listProfiles()
  if (profiles.length === 1) return profiles[0]
  return ''
}

function readWindowState() {
  try {
    const s = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    if (typeof s.width === 'number' && typeof s.height === 'number' && s.width >= 800 && s.height >= 560) {
      // Clamp to a display that still exists (a monitor may have been unplugged).
      const visible = screen.getAllDisplays().some((d) => {
        const a = d.workArea
        return (
          typeof s.x === 'number' &&
          typeof s.y === 'number' &&
          s.x + s.width > a.x + 80 &&
          s.y + s.height > a.y + 80 &&
          s.x < a.x + a.width - 80 &&
          s.y < a.y + a.height - 80
        )
      })
      return visible ? s : { width: s.width, height: s.height, maximized: !!s.maximized }
    }
  } catch {
    /* first run */
  }
  return null
}

function saveWindowState() {
  if (!win || win.isDestroyed()) return
  try {
    const bounds = win.getNormalBounds()
    fs.writeFileSync(stateFile, JSON.stringify({ ...bounds, maximized: win.isMaximized() }, null, 2))
  } catch {
    /* non-fatal */
  }
}

function uniqueDownloadPath(dir, filename) {
  const ext = path.extname(filename)
  const base = path.basename(filename, ext)
  let candidate = path.join(dir, filename)
  for (let i = 1; fs.existsSync(candidate) && i < 1000; i++) {
    candidate = path.join(dir, `${base} (${i})${ext}`)
  }
  return candidate
}

function wireDownloads() {
  session.defaultSession.on('will-download', (_event, item) => {
    const target = uniqueDownloadPath(app.getPath('downloads'), item.getFilename())
    item.setSavePath(target)
    item.once('done', (_e, state) => {
      if (state !== 'completed' || !Notification.isSupported()) return
      const n = new Notification({ title: 'Download complete', body: path.basename(target) })
      n.on('click', () => shell.showItemInFolder(target))
      n.show()
    })
  })
}

function applyProfileFromFile(file) {
  let cfg
  try {
    cfg = JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch (err) {
    dialog.showErrorBox('Invalid profile', `${path.basename(file)} is not valid JSON:\n${err.message}`)
    return false
  }
  for (const key of ['operator', 'lhost', 'lport', 'certificate', 'private_key', 'ca_certificate']) {
    if (!cfg[key]) {
      dialog.showErrorBox(
        'Invalid profile',
        `${path.basename(file)} is missing "${key}" — it is not a sliver-client profile.`,
      )
      return false
    }
  }
  ensureDir(profilesDir)
  const dst = path.join(profilesDir, path.basename(file))
  try {
    fs.copyFileSync(file, dst)
    fs.chmodSync(dst, 0o600)
  } catch (err) {
    dialog.showErrorBox('Could not import profile', err.message)
    return false
  }
  return true
}

async function addProfilesInteractive() {
  const res = await dialog.showOpenDialog(win, {
    title: 'Add operator profile(s)',
    message: 'Pick sliver-client profile JSON files (they contain private keys)',
    properties: ['openFile', 'multiSelections'],
    filters: [{ name: 'Sliver client profile', extensions: ['json'] }],
  })
  if (res.canceled || res.filePaths.length === 0) return
  let imported = 0
  for (const f of res.filePaths) if (applyProfileFromFile(f)) imported++
  if (imported > 0 && win && !win.isDestroyed()) {
    win.webContents.reload()
    if (Notification.isSupported()) {
      new Notification({
        title: APP_NAME,
        body: `${imported} profile${imported > 1 ? 's' : ''} imported — reloaded`,
      }).show()
    }
  }
}


function buildMenu() {
  const isMac = process.platform === 'darwin'
  const template = [
    ...(isMac
      ? [
          {
            label: APP_NAME,
            submenu: [
              { role: 'about' },
              { type: 'separator' },
              { role: 'hide' },
              { role: 'hideOthers' },
              { role: 'unhide' },
              { type: 'separator' },
              { role: 'quit' },
            ],
          },
        ]
      : []),
    {
      label: 'File',
      submenu: [
        {
          label: 'Add operator profile…',
          accelerator: 'CmdOrCtrl+Shift+O',
          click: () => addProfilesInteractive(),
        },
        {
          label: 'Open profiles folder',
          click: () => {
            ensureDir(profilesDir)
            shell.openPath(profilesDir)
          },
        },
        { type: 'separator' },
        { label: 'Open downloads folder', click: () => shell.openPath(app.getPath('downloads')) },
        {
          label: 'Open logs folder',
          click: () => {
            ensureDir(logsDir)
            shell.openPath(logsDir)
          },
        },
        { type: 'separator' },
        isMac ? { role: 'close' } : { role: 'quit' },
      ],
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' },
      ],
    },
    {
      label: 'View',
      submenu: [
        ...(isDev || process.env.SLIVER_UI_DEVTOOLS === '1'
          ? [{ role: 'toggleDevTools' }, { type: 'separator' }]
          : []),
        { role: 'reload' },
        { role: 'forceReload' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: 'Window',
      submenu: isMac
        ? [{ role: 'minimize' }, { role: 'zoom' }, { type: 'separator' }, { role: 'front' }]
        : [{ role: 'minimize' }, { role: 'close' }],
    },
    {
      label: 'Help',
      submenu: [
        { label: 'GitHub repository', click: () => shell.openExternal(REPO_URL) },
        { label: 'Show backend log', click: () => shell.openPath(logFile) },
      ],
    },
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
}

function createWindow(url) {
  const state = readWindowState()
  const wa = screen.getPrimaryDisplay().workArea
  const width = state?.width ?? Math.min(Math.max(Math.round(wa.width * 0.8), 1100), 1680)
  const height = state?.height ?? Math.min(Math.max(Math.round(wa.height * 0.85), 700), 1100)

  win = new BrowserWindow({
    width,
    height,
    ...(typeof state?.x === 'number' && typeof state?.y === 'number' ? { x: state.x, y: state.y } : {}),
    minWidth: 960,
    minHeight: 600,
    show: false,
    backgroundColor: '#0b0f14',
    title: APP_NAME,
    autoHideMenuBar: process.platform !== 'darwin',
    icon: nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon.png')),
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
      devTools: isDev || process.env.SLIVER_UI_DEVTOOLS === '1',
    },
  })

  const base = new URL(url).origin
  win.webContents.on('will-navigate', (event, target) => {
    if (target.startsWith(base)) return
    event.preventDefault()
    shell.openExternal(target)
  })
  win.webContents.setWindowOpenHandler(({ url: target }) => {
    if (target.startsWith(base)) return { action: 'allow' }
    shell.openExternal(target)
    return { action: 'deny' }
  })
  win.webContents.on('render-process-gone', (_e, details) => {
    if (details.reason !== 'clean-exit' && win && !win.isDestroyed()) win.reload()
  })

  win.once('ready-to-show', () => {
    if (state?.maximized) win.maximize()
    win.show()
  })
  win.on('resize', saveWindowState)
  win.on('move', saveWindowState)
  win.on('close', saveWindowState)
  win.on('closed', () => {
    win = null
  })

  win.loadURL(url)
}


function showFatal(title, message) {
  dialog.showErrorBox(title, message)
}

async function bootBackend() {
  const binary = resolveBackendBinary()
  if (!binary) {
    showFatal(
      'Sliver UI backend not found',
      isDev
        ? 'Build it first from the repository root:\n\n    make build\n\nor point SLIVER_UI_BIN at an existing sliver-ui binary.'
        : 'The bundled sliver-ui binary is missing from the app resources.',
    )
    app.quit()
    return null
  }
  ensureDir(dataDir)
  ensureDir(profilesDir)
  ensureDir(logsDir)

  // Keep the log bounded: rotate at 5 MB so an old crash log never grows forever.
  try {
    if (fs.statSync(logFile).size > 5 * 1024 * 1024) fs.renameSync(logFile, `${logFile}.1`)
  } catch {
    /* no log yet */
  }

  backend = new Backend({
    binary,
    dataDir,
    configsDirs: profileDirs(),
    logFile,
    profile: pickProfile(),
  })
  try {
    await backend.start()
  } catch (err) {
    showFatal('Sliver UI backend failed to start', String(err.message || err))
    app.quit()
    return null
  }

  backend.proc.once('exit', (code, signal) => {
    if (quitting || restarting || backend === null) return
    restarting = true
    ;(async () => {
      for (let i = 0; i < 3 && !quitting; i++) {
        await new Promise((r) => setTimeout(r, 800))
        try {
          await backend.restart()
          restarting = false
          if (win && !win.isDestroyed()) win.loadURL(backend.url)
          return
        } catch (err) {
          if (i === 2) {
            restarting = false
            showFatal(
              'Sliver UI backend stopped',
              `The backend exited (code ${code}${signal ? `, ${signal}` : ''}) and could not be restarted.

${String(err.message || err)}

Log: ${logFile}`,
            )
            app.quit()
          }
        }
      }
    })()
  })
  return backend
}

app.on('second-instance', () => {
  if (win) {
    if (win.isMinimized()) win.restore()
    win.focus()
  }
})

app.whenReady().then(async () => {
  buildMenu()
  wireDownloads()
  const b = await bootBackend()
  if (!b) return
  createWindow(b.url)
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0 && backend?.url) createWindow(backend.url)
  })
})

app.on('window-all-closed', () => {
  app.quit()
})

app.on('before-quit', () => {
  quitting = true
  if (backend) backend.stop(true)
})


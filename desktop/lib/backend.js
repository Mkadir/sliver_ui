'use strict'

// Spawns the bundled Go binary (UI + API in one process) on a free loopback
// port and waits until it answers. The Electron shell only ever talks to
// 127.0.0.1, so the page is a secure context (WebCrypto, clipboard, WebSocket
// all work) and nothing is reachable from the network.

const { spawn, spawnSync } = require('node:child_process')
const fs = require('node:fs')
const http = require('node:http')
const net = require('node:net')
const path = require('node:path')

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address()
      srv.close(() => resolve(port))
    })
  })
}

function probe(port, timeoutMs) {
  return new Promise((resolve) => {
    const req = http.get(
      { host: '127.0.0.1', port, path: '/api/info', timeout: timeoutMs ?? 800 },
      (res) => {
        res.resume()
        resolve(true)
      },
    )
    req.on('timeout', () => {
      req.destroy()
      resolve(false)
    })
    req.on('error', () => resolve(false))
  })
}

function readTail(file, lines = 25) {
  try {
    const text = fs.readFileSync(file, 'utf8')
    return text.split(/\r?\n/).filter(Boolean).slice(-lines).join('\n')
  } catch {
    return ''
  }
}

class Backend {
  /**
   * @param {object} opts
   * @param {string} opts.binary   absolute path to sliver-ui(.exe)
   * @param {string} opts.dataDir  SLIVER_UI_DATA (manifest + operator store)
   * @param {string[]} opts.configsDirs profile search path (ours first)
   * @param {string} opts.logFile  backend stdout/stderr
   * @param {string} [opts.profile] profile to auto-connect on startup
   */
  constructor(opts) {
    this.opts = opts
    this.proc = null
    this.port = null
    this.port_ = null
    this.logStream = null
    this.stopping = false
    this.healthTimer = null
  }

  get url() {
    return this.port ? `http://127.0.0.1:${this.port}/` : null
  }

  async start() {
    fs.mkdirSync(this.opts.dataDir, { recursive: true })
    fs.mkdirSync(path.dirname(this.opts.logFile), { recursive: true })
    this.logStream = fs.createWriteStream(this.opts.logFile, { flags: 'a' })

    let lastError = null
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        return await this.startOnce()
      } catch (err) {
        lastError = err
        this.killChild()
        if (!/address already in use|EADDRINUSE/i.test(String(err.message))) break
      }
    }
    throw lastError
  }

  async startOnce() {
    const port = await freePort()
    const env = { ...process.env }
    // Desktop mode is loopback-only: no UI login, no inherited credentials.
    delete env.SLIVER_UI_USER
    delete env.SLIVER_UI_PASS
    delete env.SLIVER_PROFILE
    delete env.SLIVER_UI_ADDR
    env.SLIVER_UI_DATA = this.opts.dataDir
    env.SLIVER_CLIENT_CONFIGS = this.opts.configsDirs.join(path.delimiter)

    const args = ['--addr', `127.0.0.1:${port}`, '--no-window', '--no-browser']
    if (this.opts.profile) args.push('--profile', this.opts.profile)

    this.logStream.write(`\n[${new Date().toISOString()}] starting ${this.opts.binary} ${args.join(' ')}\n`)
    const proc = spawn(this.opts.binary, args, {
      cwd: this.opts.dataDir,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })
    this.proc = proc
    this.port = port

    const pipe = (chunk) => {
      const text = chunk.toString()
      this.logStream.write(text)
      // Keep the last lines in memory for the failure dialog.
      this.tail = ((this.tail || '') + text).slice(-4000)
    }
    proc.stdout.on('data', pipe)
    proc.stderr.on('data', pipe)

    let exited = null
    proc.once('exit', (code, signal) => {
      exited = { code, signal }
    })
    proc.once('error', (err) => {
      exited = { code: -1, signal: null, error: err.message }
    })

    const deadline = Date.now() + 20000
    while (Date.now() < deadline) {
      if (exited) {
        const log = this.tail || readTail(this.opts.logFile)
        throw new Error(
          `backend exited (code ${exited.code}${exited.error ? `, ${exited.error}` : ''}) before it answered on :${port}\n\n${log}`,
        )
      }
      if (await probe(port)) return this
      await new Promise((r) => setTimeout(r, 150))
    }
    throw new Error(`backend did not answer on 127.0.0.1:${port} within 20s\n\n${this.tail || ''}`)
  }

  /** Called when the backend dies unexpectedly; resolves when it is back. */
  async restart() {
    this.stop(false)
    await new Promise((r) => setTimeout(r, 400))
    return this.start()
  }

  killChild() {
    const proc = this.proc
    this.proc = null
    if (!proc || proc.exitCode !== null) return
    try {
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/pid', String(proc.pid), '/T', '/F'], { stdio: 'ignore' })
      } else {
        proc.kill('SIGTERM')
        setTimeout(() => {
          try {
            if (proc.exitCode === null) proc.kill('SIGKILL')
          } catch {
            /* already gone */
          }
        }, 2500).unref()
      }
    } catch {
      /* already gone */
    }
  }

  stop(final = true) {
    if (final) this.stopping = true
    if (this.healthTimer) clearInterval(this.healthTimer)
    this.killChild()
    this.port = null
    if (final && this.logStream) {
      try {
        this.logStream.end()
      } catch {
        /* ignore */
      }
      this.logStream = null
    }
  }
}

module.exports = { Backend, freePort, probe }

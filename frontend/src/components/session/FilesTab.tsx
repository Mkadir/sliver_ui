import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../../lib/api'
import { base64ToBytes, bytesToText, triggerDownload } from '../../lib/binary'
import { clearFileRecents, loadFileRecents, rememberFileRecent } from '../../lib/filesRecents'
import { joinPath, parentOf } from '../../lib/paths'
import { useMediaQuery } from '../../lib/useMediaQuery'
import { virtualWindow } from '../../lib/virtualWindow'
import type { DirView } from '../../lib/types'
import ConfirmDialog from '../common/ConfirmDialog'
import '../../pages/pages.css'

/** Row height used by the virtual window (cell 36px + 1px border). */
const FS_ROW_HEIGHT = 37
/** Viewport used before the scroll container has been measured (and in jsdom). */
const FS_FALLBACK_VIEWPORT = 600

type SortKey = 'name' | 'size' | 'time'

function fmtSize(size: number): string {
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  if (size < 1024 * 1024 * 1024) return `${(size / 1024 / 1024).toFixed(1)} MB`
  return `${(size / 1024 / 1024 / 1024).toFixed(2)} GB`
}

function fmtTime(ms: number): string {
  if (!ms) return '-'
  return new Date(ms * 1000).toLocaleString()
}

export default function FilesTab({
  sessionId,
  os,
  hostKey,
}: {
  sessionId: string
  os?: string
  hostKey?: string
}) {
  const { t } = useTranslation()
  const recentsKey = hostKey || sessionId
  const [dir, setDir] = useState<DirView | null>(null)
  const [path, setPath] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(false)
  const [viewing, setViewing] = useState<{ name: string; data: string } | null>(null)
  const [confirmDelete, setConfirmDelete] = useState<{ name: string; isDir: boolean } | null>(null)
  const [recursive, setRecursive] = useState(false)
  const [busy, setBusy] = useState(false)
  const [lootBusy, setLootBusy] = useState('')
  const [recents, setRecents] = useState(() => loadFileRecents(recentsKey))
  const uploadRef = useRef<HTMLInputElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)
  const [query, setQuery] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('name')
  const [sortDir, setSortDir] = useState<1 | -1>(1)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewportH, setViewportH] = useState(0)
  const [rowH, setRowH] = useState(FS_ROW_HEIGHT)
  const [limit, setLimit] = useState<number | undefined>(undefined)
  // Narrow screens drop the type/modified columns (they are the least useful
  // and the name/actions need the space).
  const compact = useMediaQuery('(max-width: 1100px)')

  const load = useCallback(
    async (p: string, limitOverride?: number) => {
      setLoading(true)
      setError('')
      try {
        const d = await api.fsList(sessionId, p || undefined, limitOverride ?? limit)
        setDir(d)
        setPath(d.Path)
        if (d.Path) setRecents(rememberFileRecent(recentsKey, d.Path))
      } catch (e) {
        setError((e as Error).message)
      } finally {
        setLoading(false)
      }
    },
    [sessionId, recentsKey, limit],
  )

  useEffect(() => {
    setRecents(loadFileRecents(recentsKey))
  }, [recentsKey])

  useEffect(() => {
    load(path)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId])

  const sep = os === 'windows' ? '\\' : '/'

  const enter = (name: string) => {
    setViewing(null)
    const next = joinPath(path, name, sep)
    load(next)
  }

  const up = () => {
    setViewing(null)
    load(parentOf(path, sep))
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target
      if (el instanceof Element && el.closest('input, textarea, select')) return
      if (e.key === 'Backspace') {
        e.preventDefault()
        up()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [path, load, os])

  const refresh = () => load(path)

  // Re-fetch without the server-side cap (0 = "everything", hard ceiling 200k).
  const loadAll = () => {
    setLimit(0)
    void load(path, 0)
  }

  // Filter + sort happen in the browser (the teamserver already sends the whole
  // directory, sorted dirs-first). Windowing then keeps the DOM small.
  const entries = useMemo(() => {
    const list = dir?.Files ? [...dir.Files] : []
    const q = query.trim().toLowerCase()
    const filtered = q ? list.filter((f) => f.Name.toLowerCase().includes(q)) : list
    filtered.sort((a, b) => {
      if (a.IsDir !== b.IsDir) return a.IsDir ? -1 : 1
      let cmp = 0
      if (sortKey === 'size') cmp = a.Size - b.Size
      else if (sortKey === 'time') cmp = a.ModTime - b.ModTime
      if (cmp === 0) cmp = a.Name.localeCompare(b.Name)
      return cmp * sortDir
    })
    return filtered
  }, [dir, query, sortKey, sortDir])

  const win = virtualWindow(entries.length, rowH, scrollTop, viewportH || FS_FALLBACK_VIEWPORT)
  const visible = entries.slice(win.start, win.end)
  const dirTotal = dir?.Total ?? dir?.Files.length ?? 0

  // Measure the scroll viewport (and a real row, if the browser can lay it out).
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const measure = () => {
      setViewportH(el.clientHeight)
      const probe = el.querySelector<HTMLTableRowElement>('tbody tr[data-row]')
      const h = probe?.getBoundingClientRect().height
      if (h && h > 0) setRowH(h)
    }
    measure()
    let ro: ResizeObserver | undefined
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(measure)
      ro.observe(el)
    } else {
      window.addEventListener('resize', measure)
    }
    return () => {
      ro?.disconnect()
      window.removeEventListener('resize', measure)
    }
  }, [entries.length])

  // New directory / filter / sort order starts at the top.
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0
    setScrollTop(0)
  }, [path, query, sortKey, sortDir])

  const onScroll = (e: React.UIEvent<HTMLDivElement>) => setScrollTop(e.currentTarget.scrollTop)

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 1 ? -1 : 1))
      return
    }
    setSortKey(key)
    setSortDir(1)
  }

  const sortArrow = (key: SortKey) => (sortKey === key ? (sortDir === 1 ? ' ▲' : ' ▼') : '')

  const mkdir = async () => {
    const name = window.prompt(t('files.mkdir'))
    if (!name) return
    try {
      await api.fsMkdir(sessionId, joinPath(path, name, sep))
      setMessage(t('files.refresh'))
      refresh()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const onUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      const buf = await file.arrayBuffer()
      const b64 = arrayBufferToBase64(buf)
      await api.fsUpload(sessionId, joinPath(path, file.name, sep), b64)
      setMessage(t('files.uploaded', { name: file.name }))
      refresh()
    } catch (err) {
      setError((err as Error).message)
    }
    e.target.value = ''
  }

  const remove = async (name: string) => {
    setBusy(true)
    try {
      await api.fsRm(sessionId, joinPath(path, name, sep), recursive)
      setConfirmDelete(null)
      refresh()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const download = async (name: string, isDir: boolean) => {
    if (isDir) return
    try {
      const res = await api.fsDownload(sessionId, joinPath(path, name, sep))
      const bytes = base64ToBytes(res.Data)
      triggerDownload(res.Name || name, bytes)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const saveLoot = async (name: string) => {
    setLootBusy(name)
    setError('')
    try {
      const res = await api.fsDownload(sessionId, joinPath(path, name, sep))
      const lootName = res.Name || name
      await api.lootAdd({
        type: 'file',
        name: lootName,
        file_name: lootName,
        file_type: 'binary',
        file_data_b64: res.Data,
      })
      setMessage(t('files.lootSaved', { name: lootName }))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLootBusy('')
    }
  }

  const view = async (name: string, isDir: boolean) => {
    if (isDir) {
      enter(name)
      return
    }
    try {
      const res = await api.fsCat(sessionId, joinPath(path, name, sep))
      setViewing({ name: res.Name || name, data: res.Data })
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const rename = async (name: string) => {
    const newName = window.prompt(t('files.renamePrompt', { name }), name)
    if (!newName || newName === name) return
    try {
      await api.fsMv(sessionId, joinPath(path, name, sep), joinPath(path, newName, sep))
      setMessage(t('files.renamed', { old: name, new: newName }))
      refresh()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  return (
    <div className="card card-flush">
      <div style={{ padding: '14px 16px' }}>
        <div className="fs-toolbar">
          <button type="button" className="btn sm" onClick={up} disabled={!path || path === '/'}>
            {t('files.up')}
          </button>
          <button type="button" className="btn sm" onClick={refresh}>
            {t('files.refresh')}
          </button>
          <input
            className="fs-path"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') load(path)
            }}
          />
          <button type="button" className="btn sm" onClick={() => load(path)}>
            {t('files.reload')}
          </button>
          <button type="button" className="btn sm primary" onClick={mkdir}>
            {t('files.mkdir')}
          </button>
          <button type="button" className="btn sm" onClick={() => uploadRef.current?.click()}>
            {t('files.upload')}
          </button>
          <input ref={uploadRef} type="file" hidden onChange={onUpload} />
        </div>
        <div className="fs-recents">
          <span className="fs-recents-label">{t('files.recents')}</span>
          {recents.length === 0 ? (
            <span className="muted">{t('files.recentsEmpty')}</span>
          ) : (
            recents.map((r) => (
              <button
                type="button"
                key={r.path}
                className="btn sm fs-recent-chip"
                title={r.path}
                onClick={() => load(r.path)}
              >
                {r.path}
              </button>
            ))
          )}
          <button
            type="button"
            className="btn sm"
            onClick={() => {
              clearFileRecents(recentsKey)
              setRecents([])
            }}
          >
            {t('files.recentsClear')}
          </button>
          <span className="form-hint">{t('files.recentsHint')}</span>
        </div>
        {error && <div className="error-banner">{error}</div>}
        <div className="fs-meta">
          <input
            className="fs-search"
            type="search"
            value={query}
            placeholder={t('files.searchPlaceholder')}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="muted fs-count">
            {query.trim()
              ? t('files.showingFiltered', { shown: entries.length, total: dirTotal })
              : t('files.showing', { shown: entries.length })}
          </span>
          {query !== '' && (
            <button type="button" className="btn sm" onClick={() => setQuery('')}>
              {t('files.clearFilter')}
            </button>
          )}
        </div>
        {dir?.Truncated && (
          <div className="form-hint warn-hint" style={{ marginTop: 8 }}>
            {t('files.truncated', { shown: dir.Files.length, total: dirTotal })}{' '}
            <button type="button" className="btn sm" onClick={loadAll}>
              {t('files.loadAll', { total: dirTotal })}
            </button>
          </div>
        )}
        {message && (
          <div
            className="error-banner"
            style={{
              borderColor: 'var(--green)',
              color: 'var(--green)',
              background: 'var(--success-bg)',
            }}
          >
            {message}
          </div>
        )}
      </div>

      {loading ? (
        <div className="empty">{t('common.loading')}</div>
      ) : !dir || !dir.Files || dir.Files.length === 0 ? (
        <div className="empty">{t('files.empty')}</div>
      ) : (
        <div className="fs-scroll" ref={scrollRef} onScroll={onScroll} data-testid="fs-scroll">
          <table className="data fs-table">
            <colgroup>
              <col />
              <col style={{ width: 92 }} />
              {!compact && <col style={{ width: 92 }} />}
              {!compact && <col style={{ width: 172 }} />}
              <col style={{ width: 384 }} />
            </colgroup>
            <thead>
              <tr>
                <th className="sortable" onClick={() => toggleSort('name')}>
                  {t('files.name')}
                  {sortArrow('name')}
                </th>
                <th className="sortable" onClick={() => toggleSort('size')}>
                  {t('files.size')}
                  {sortArrow('size')}
                </th>
                {!compact && <th>{t('files.type')}</th>}
                {!compact && (
                  <th className="sortable" onClick={() => toggleSort('time')}>
                    {t('files.modified')}
                    {sortArrow('time')}
                  </th>
                )}
                <th></th>
              </tr>
            </thead>
            <tbody>
              {win.topPad > 0 && (
                <tr aria-hidden="true">
                  <td colSpan={compact ? 3 : 5} style={{ height: win.topPad, padding: 0, border: 0 }} />
                </tr>
              )}
              {visible.map((f, i) => (
                <tr key={`${win.start + i}-${f.Name}`} data-row>
                  <td className="fs-cell-name mono" title={f.Name} onClick={() => view(f.Name, f.IsDir)}>
                    <span className="fs-name">
                      {f.IsDir && (
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="fs-name-icon">
                          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                        </svg>
                      )}
                      <span className="fs-name-text">{f.Name}</span>
                    </span>
                  </td>
                  <td className="mono">{f.IsDir ? '-' : fmtSize(f.Size)}</td>
                  {!compact && <td>{f.IsDir ? 'dir' : f.Mode || 'file'}</td>}
                  {!compact && <td className="mono">{fmtTime(f.ModTime)}</td>}
                  <td>
                    <div className="fs-actions">
                      <button type="button" className="btn sm" onClick={() => view(f.Name, f.IsDir)}>
                        {f.IsDir ? t('files.path') : t('files.cat')}
                      </button>
                      {!f.IsDir && (
                        <button type="button" className="btn sm" onClick={() => download(f.Name, false)}>
                          {t('files.download')}
                        </button>
                      )}
                      {!f.IsDir && (
                        <button
                          type="button"
                          className="btn sm"
                          disabled={lootBusy === f.Name}
                          onClick={() => void saveLoot(f.Name)}
                        >
                          {lootBusy === f.Name ? t('files.savingLoot') : t('files.saveLoot')}
                        </button>
                      )}
                      <button type="button" className="btn sm" onClick={() => rename(f.Name)}>
                        {t('files.rename')}
                      </button>
                      <button type="button"
                        className="btn sm danger"
                        onClick={() => {
                          setRecursive(false)
                          setConfirmDelete({ name: f.Name, isDir: f.IsDir })
                        }}
                      >
                        {t('files.delete')}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {visible.length === 0 && (
                <tr>
                  <td colSpan={compact ? 3 : 5} className="empty">
                    {t('files.noMatches', { query })}
                  </td>
                </tr>
              )}
              {win.bottomPad > 0 && (
                <tr aria-hidden="true">
                  <td colSpan={compact ? 3 : 5} style={{ height: win.bottomPad, padding: 0, border: 0 }} />
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {viewing && (
        <div className="file-viewer">
          <div className="file-viewer-header">
            <span className="mono">{viewing.name}</span>
            <span>
              <button type="button" className="btn sm danger" onClick={() => setViewing(null)}>
                {t('files.close')}
              </button>
            </span>
          </div>
          <pre>{bytesToText(viewing.data)}</pre>
        </div>
      )}

      <ConfirmDialog
        open={!!confirmDelete}
        title={t('files.confirmDeleteTitle')}
        danger
        busy={busy}
        confirmLabel={t('files.delete')}
        onConfirm={() => confirmDelete && remove(confirmDelete.name)}
        onCancel={() => setConfirmDelete(null)}
      >
        <p>{confirmDelete ? t('files.confirmDelete', { name: confirmDelete.name }) : ''}</p>
        {confirmDelete?.isDir && (
          <label className="fs-recursive" style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 10 }}>
            <input
              type="checkbox"
              checked={recursive}
              onChange={(e) => setRecursive(e.target.checked)}
            />
            <span>{t('files.recursive')}</span>
          </label>
        )}
      </ConfirmDialog>
    </div>
  )
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf)
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

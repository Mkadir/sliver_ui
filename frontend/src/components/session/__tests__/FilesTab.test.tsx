import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import FilesTab from '../FilesTab'
import { api } from '../../../lib/api'
import type { DirView, FileEntry } from '../../../lib/types'

vi.mock('../../../lib/api', () => ({
  api: {
    fsList: vi.fn(),
    fsCat: vi.fn(),
    fsDownload: vi.fn(),
    fsRm: vi.fn(),
    fsMkdir: vi.fn(),
    fsUpload: vi.fn(),
    fsMv: vi.fn(),
    lootAdd: vi.fn(),
  },
}))

const mocked = vi.mocked(api)

const LONG_NAME = `${'a'.repeat(400)}.exe`

function makeDir(bulk: number): DirView {
  const files: FileEntry[] = [
    { Name: 'docs', IsDir: true, Size: 0, ModTime: 1700000000, Mode: 'drwxr-xr-x' },
    { Name: LONG_NAME, IsDir: false, Size: 1234, ModTime: 1700000000, Mode: '-rw-r--r--' },
    { Name: 'needle-target.txt', IsDir: false, Size: 42, ModTime: 1700000000, Mode: '-rw-r--r--' },
  ]
  for (let i = 0; i < bulk; i++) {
    files.push({
      Name: `file-${String(i).padStart(6, '0')}.log`,
      IsDir: false,
      Size: i,
      ModTime: 1700000000 + i,
      Mode: '-rw-r--r--',
    })
  }
  return { Path: '/var/log', Exists: true, Files: files }
}

function renderTab() {
  return render(<FilesTab sessionId="s1" os="linux" hostKey="h1" />)
}

beforeEach(() => {
  localStorage.clear()
  mocked.fsList.mockReset()
})

describe('FilesTab with huge directories', () => {
  it('keeps the DOM bounded and preserves full long names', async () => {
    mocked.fsList.mockResolvedValue(makeDir(5000))
    renderTab()

    await waitFor(() => expect(document.querySelectorAll('tr[data-row]').length).toBeGreaterThan(0))

    // Virtualised: only the visible window (+ overscan) is in the DOM.
    const rows = document.querySelectorAll('tr[data-row]').length
    expect(rows).toBeLessThan(120)

    // All entries are still counted and announceable to the operator.
    expect(screen.getByText('5003 entries')).toBeInTheDocument()

    // A 400+ character name is rendered once, in a cell that can ellipsize, with
    // the full value in the title tooltip.
    const cell = document.querySelector(`td[title="${LONG_NAME}"]`)
    expect(cell).toBeTruthy()
    expect(cell?.querySelector('.fs-name-text')?.textContent).toBe(LONG_NAME)
  })

  it('filters by name and shows the match count', async () => {
    mocked.fsList.mockResolvedValue(makeDir(2000))
    renderTab()

    await waitFor(() => expect(document.querySelectorAll('tr[data-row]').length).toBeGreaterThan(0))
    expect(screen.getByText('2003 entries')).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText(/Filter by name/), { target: { value: 'needle' } })

    await waitFor(() => expect(document.querySelectorAll('tr[data-row]').length).toBe(1))
    expect(screen.getByText('1 of 2003 entries')).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText(/Filter by name/), { target: { value: 'no-such-file' } })
    await waitFor(() => expect(screen.getByText(/No entries match/)).toBeInTheDocument())
  })

  it('offers load-all when the listing is capped and reloads uncapped', async () => {
    const full = makeDir(300)
    mocked.fsList.mockResolvedValueOnce({
      ...full,
      Files: full.Files.slice(0, 100),
      Total: full.Files.length,
      Truncated: true,
    })
    mocked.fsList.mockResolvedValueOnce(full)
    renderTab()

    await waitFor(() => expect(screen.getByText(/Showing the first 100 of 303 entries/)).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /Load all 303/ }))

    await waitFor(() => expect(mocked.fsList).toHaveBeenLastCalledWith('s1', '/var/log', 0))
    await waitFor(() => expect(screen.queryByText(/Showing the first/)).not.toBeInTheDocument())
    expect(document.querySelectorAll('tr[data-row]').length).toBeLessThan(120)
  })
})

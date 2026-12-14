/**
 * Pure windowing math for long, fixed-height lists.
 *
 * Rendering thousands of rows (Sliver directories regularly exceed 10k entries)
 * freezes the browser: every row is 5 cells + 5 buttons. This keeps the DOM at
 * "visible rows + overscan" and pads the rest with spacer rows.
 */
export interface VirtualWindow {
  /** First visible index (inclusive). */
  start: number
  /** Last visible index (exclusive). */
  end: number
  /** Height of the spacer row above the window. */
  topPad: number
  /** Height of the spacer row below the window. */
  bottomPad: number
}

export function virtualWindow(
  itemCount: number,
  rowHeight: number,
  scrollTop: number,
  viewportHeight: number,
  overscan = 8,
): VirtualWindow {
  const count = Number.isFinite(itemCount) ? Math.max(0, Math.trunc(itemCount)) : 0
  if (count === 0) {
    return { start: 0, end: 0, topPad: 0, bottomPad: 0 }
  }
  const row = rowHeight > 0 ? rowHeight : 1
  const view = viewportHeight > 0 ? viewportHeight : row * 12
  const visible = Math.max(1, Math.ceil(view / row))
  const first = Math.floor(Math.max(0, scrollTop) / row)
  const start = Math.max(0, Math.min(count - 1, first - overscan))
  const end = Math.min(count, Math.max(start + 1, first + visible + overscan))
  return {
    start,
    end,
    topPad: start * row,
    bottomPad: Math.max(0, (count - end) * row),
  }
}

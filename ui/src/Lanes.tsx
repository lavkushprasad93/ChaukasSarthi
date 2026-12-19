import { useEffect, useRef, useState } from 'react'

import type { Incident, TimelineEntry } from './api.ts'
import { clock, lanes, tacticName, ticks, type Mark } from './logic.ts'
import { fill } from './ui.tsx'

const SLOT = 26 // Pixels. A mark is at most 22 wide, so neighbours never touch.
const LANE = 36

/** Every alert of an incident by time (left to right) and ATT&CK tactic (top to bottom). */
export function Lanes({
  incident,
  onOpen,
}: {
  incident: Incident
  onOpen: (alertId: string) => void
}) {
  const plot = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  const [active, setActive] = useState<{ mark: Mark; row: number } | null>(null)
  useEffect(() => {
    if (!plot.current) return
    const observer = new ResizeObserver(([entry]) => setWidth(entry?.contentRect.width ?? 0))
    observer.observe(plot.current)
    return () => observer.disconnect()
  }, [])
  const rows = [...lanes(incident.timeline, Math.floor(width / SLOT))]
  const axis = ticks(incident.start, incident.end, Math.max(Math.floor(width / 90), 2))

  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] pb-6 text-sm sm:grid-cols-[10rem_minmax(0,1fr)]">
      <div>
        {rows.map(([tactic]) => (
          <div key={tactic} className="flex items-center pr-3 leading-tight" style={{ height: LANE }}>
            {tacticName(tactic)}
          </div>
        ))}
      </div>
      <div ref={plot} className="relative">
        {axis.map((tick) => (
          <div
            key={tick.position}
            className="absolute top-0 -bottom-1 border-l border-line"
            style={{ left: `${tick.position * 100}%` }}
          >
            <span className="absolute top-full -translate-x-1/2 pt-0.5 text-xs text-muted tabular-nums">
              {tick.label}
            </span>
          </div>
        ))}
        {width > 0 &&
          rows.map(([tactic, marks], row) => (
            <div key={tactic} className="relative" style={{ height: LANE }}>
              <div className="absolute inset-x-0 top-1/2 h-px bg-line" />
              {marks.map((mark) => (
                <MarkButton
                  key={mark.position}
                  mark={mark}
                  tactic={tactic}
                  onOpen={onOpen}
                  onActive={(on) => setActive(on ? { mark, row } : null)}
                />
              ))}
            </div>
          ))}
        {active && (
          <Tooltip mark={active.mark} top={(active.row + 1) * LANE - 2} width={width} />
        )}
      </div>
    </div>
  )
}

function MarkButton({
  mark,
  tactic,
  onOpen,
  onActive,
}: {
  mark: Mark
  tactic: string
  onOpen: (alertId: string) => void
  onActive: (on: boolean) => void
}) {
  const count = mark.entries.length
  const worst = mark.entries.find((entry) => entry.severity === mark.severity) ?? mark.entries[0]
  if (!worst) return null
  const more = count > 1 ? ` and ${count - 1} more` : ''
  return (
    <button
      type="button"
      onClick={() => onOpen(worst.alert_id)}
      onMouseEnter={() => onActive(true)}
      onMouseLeave={() => onActive(false)}
      onFocus={() => onActive(true)}
      onBlur={() => onActive(false)}
      aria-label={`${tacticName(tactic)}, ${clock(worst.time)}, ${mark.severity}: ${worst.title}${more}`}
      className="absolute top-1/2 grid size-[26px] -translate-1/2 place-items-center rounded-full"
      style={{ left: `${mark.position * 100}%` }}
    >
      <span
        className={`grid place-items-center rounded-full text-[11px] leading-none font-semibold ring-2 ring-panel ${count > 1 ? 'size-[22px]' : 'size-3'}`}
        style={fill(mark.severity)}
      >
        {count > 99 ? '99+' : count > 1 && count}
      </span>
    </button>
  )
}

function Tooltip({ mark, top, width }: { mark: Mark; top: number; width: number }) {
  const titles = new Map<string, TimelineEntry[]>()
  for (const entry of mark.entries) {
    titles.set(entry.title, [...(titles.get(entry.title) ?? []), entry])
  }
  const size = Math.min(288, width)
  const left = Math.min(Math.max(mark.position * width - size / 2, 0), width - size)
  const [from, to] = [mark.entries[0], mark.entries.at(-1)].map((e) => (e ? clock(e.time) : ''))
  return (
    <div
      className="pointer-events-none absolute z-10 rounded border border-line bg-panel p-3 shadow-md"
      style={{ top, left, width: size }}
    >
      <p className="text-muted tabular-nums">{from === to ? from : `${from} to ${to}`}</p>
      <ul>
        {[...titles].slice(0, 5).map(([title, entries]) => (
          <li key={title}>
            {title}
            {entries.length > 1 && ` (${entries.length} times)`}
          </li>
        ))}
        {titles.size > 5 && <li>and {titles.size - 5} more kinds of alert</li>}
      </ul>
    </div>
  )
}

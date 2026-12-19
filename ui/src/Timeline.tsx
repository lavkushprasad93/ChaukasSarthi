import { useEffect, useRef, useState } from 'react'

import { query, useApi, type IncidentDetail, type LogEvent, type TimelineEntry } from './api.ts'
import { clock, estimate } from './logic.ts'
import { BUTTON, LINK, SeverityTag } from './ui.tsx'

/** All alerts of an incident in order, each with the log records behind it. */
export function Timeline({
  detail,
  found,
  events,
}: {
  detail: IncidentDetail
  found: { id: string; count: number } | null
  events: boolean
}) {
  const entries = detail.incident.timeline
  const hidden = new Set(detail.hidden_alerts)
  const [all, setAll] = useState(hidden.size === entries.length)
  useEffect(() => {
    if (found && detail.hidden_alerts.includes(found.id)) setAll(true)
  }, [found, detail.hidden_alerts])
  const shown = all ? entries : entries.filter((entry) => !hidden.has(entry.alert_id))
  return (
    <section className="mt-8">
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
        <h2 className="text-lg">Timeline</h2>
        {hidden.size > 0 && hidden.size < entries.length && (
          <label className="flex cursor-pointer items-center gap-1.5 text-sm">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
            Include {hidden.size} low-ranked {hidden.size === 1 ? 'alert' : 'alerts'}
          </label>
        )}
      </div>
      <ol className="mt-2 border-t border-line">
        {shown.map((entry) => (
          <Entry
            key={entry.alert_id}
            entry={entry}
            low={hidden.has(entry.alert_id)}
            found={found?.id === entry.alert_id ? found.count : 0}
            events={events}
          />
        ))}
      </ol>
    </section>
  )
}

function Entry({
  entry,
  low,
  found,
  events,
}: {
  entry: TimelineEntry
  low: boolean
  found: number
  events: boolean
}) {
  const [open, setOpen] = useState(false)
  const item = useRef<HTMLLIElement>(null)
  useEffect(() => {
    if (found) item.current?.scrollIntoView({ block: 'center' })
  }, [found])
  const records = entry.evidence.length
  return (
    <li
      ref={item}
      className={`grid gap-x-4 gap-y-1 border-b border-line px-3 py-3 sm:grid-cols-[4.5rem_4rem_minmax(0,1fr)] ${found ? 'found' : ''}`}
    >
      <time dateTime={entry.time} className="tabular-nums">
        {clock(entry.time)}
      </time>
      <SeverityTag severity={entry.severity} />
      <div className="min-w-0">
        <p className="flex flex-wrap items-baseline gap-x-3">
          <span className={`font-semibold ${low ? 'text-muted' : ''}`}>{entry.title}</span>
          {entry.techniques.map((technique) => (
            <a
              key={technique}
              href={`#/alerts?technique=${technique}`}
              className={`${LINK} text-sm`}
            >
              {technique}
            </a>
          ))}
          <span className="text-sm text-muted">
            {estimate(entry.score, entry.severity)} likely{low && ', low-ranked'}
          </span>
        </p>
        <p className="mt-1 font-mono text-[13px] leading-relaxed [overflow-wrap:anywhere]">
          {entry.description}
        </p>
        <p className="mt-1 flex flex-wrap gap-x-4 text-sm text-muted">
          <span>Account: {entry.user ?? 'not recorded'}</span>
          {events && (
            <button
              type="button"
              className={LINK}
              aria-expanded={open}
              onClick={() => setOpen(!open)}
            >
              {open ? 'Hide' : 'Show'} {records === 1 ? 'log record' : `${records} log records`}
            </button>
          )}
        </p>
        {open && <Records refs={entry.evidence} />}
      </div>
    </li>
  )
}

function Records({ refs }: { refs: string[] }) {
  const [index, setIndex] = useState(0)
  const ref = refs[index] ?? ''
  const loaded = useApi<LogEvent>(`/api/events${query({ ref })}`)
  const { fields, raw_ref: _, ...known } = loaded.data ?? {}
  return (
    <div className="mt-3 rounded-md bg-panel p-4 text-sm">
      {refs.length > 1 && (
        <p className="mb-3 flex items-center gap-3">
          <button
            type="button"
            className={BUTTON}
            disabled={index === 0}
            onClick={() => setIndex(index - 1)}
          >
            Previous
          </button>
          Record {index + 1} of {refs.length}
          <button
            type="button"
            className={BUTTON}
            disabled={index === refs.length - 1}
            onClick={() => setIndex(index + 1)}
          >
            Next
          </button>
        </p>
      )}
      <p className="text-muted [overflow-wrap:anywhere]">{ref}</p>
      {loaded.error && <p role="alert">{loaded.error}</p>}
      {loaded.data && <Fields values={known} />}
      {fields && typeof fields === 'object' && Object.keys(fields).length > 0 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-link">All fields as the log names them</summary>
          <Fields values={fields} />
        </details>
      )}
    </div>
  )
}

function Fields({ values }: { values: LogEvent }) {
  return (
    <dl className="mt-2 grid gap-x-4 sm:grid-cols-[12rem_minmax(0,1fr)]">
      {Object.entries(values)
        .filter(([, value]) => value !== null && value !== '')
        .map(([name, value]) => (
          <div key={name} className="contents">
            <dt className="pt-1 text-muted">{name.replaceAll('_', ' ')}</dt>
            <dd className="max-h-60 overflow-y-auto pt-1 font-mono text-[13px] [overflow-wrap:anywhere] whitespace-pre-wrap">
              {String(value)}
            </dd>
          </div>
        ))}
    </dl>
  )
}

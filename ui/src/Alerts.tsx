import { useCallback, useState } from 'react'

import { query, useApi, type AlertRow, type Page } from './api.ts'
import { dateTime, estimate } from './logic.ts'
import {
  BUTTON,
  CONTROL,
  FilterBar,
  LINK,
  Notice,
  Problem,
  SeverityTag,
  type Filters,
} from './ui.tsx'

const STEP = 50

export function Alerts({ params }: { params: URLSearchParams }) {
  const technique = params.get('technique')
  const [filters, setFilters] = useState<Filters>({
    q: '',
    severity: [],
    split: '',
    hidden: params.has('hidden'),
  })
  const [sort, setSort] = useState('score')
  const [offset, setOffset] = useState(0)
  const change = useCallback((next: Filters) => {
    setFilters(next)
    setOffset(0)
  }, [])
  const path = `/api/alerts${query({ ...filters, technique, sort, limit: STEP, offset })}`
  const loaded = useApi<Page<AlertRow>>(path)
  const { total = 0, items = [] } = loaded.data ?? {}

  return (
    <div className="flex flex-col lg:h-full">
      <div className="flex flex-wrap items-center gap-2 border-b border-line p-4 lg:px-6">
        <h1 className="sr-only">Alerts</h1>
        <div className="min-w-0 flex-1 basis-96">
          <FilterBar
            filters={filters}
            onChange={change}
            searchLabel="Search alert, computer, account or command"
            hiddenLabel="Include low-ranked alerts"
          />
        </div>
        <select
          value={sort}
          onChange={(event) => {
            setSort(event.target.value)
            setOffset(0)
          }}
          aria-label="Order"
          className={CONTROL}
        >
          <option value="score">Most urgent first</option>
          <option value="time">Newest first</option>
        </select>
        {technique && (
          <p className="basis-full text-sm">
            Only alerts for {technique}.{' '}
            <a href="#/alerts" className={LINK}>
              Show all techniques
            </a>
          </p>
        )}
      </div>
      {loaded.error && <Problem text={loaded.error} />}
      {loaded.data && total === 0 && (
        <Notice>No alert matches. Remove a filter or include low-ranked alerts.</Notice>
      )}
      {total > 0 && (
        <div className="min-h-0 flex-1 overflow-auto" aria-busy={loaded.loading}>
          <table className="w-full min-w-[60rem] table-fixed text-left text-sm">
            <thead className="sticky top-0 bg-page font-sign text-muted shadow-[0_1px_var(--line)]">
              <tr>
                <th className="w-24 py-2 pl-4 font-normal lg:pl-6">Severity</th>
                <th className="py-2 pr-4 font-normal">Alert and what the log says</th>
                <th className="w-52 py-2 pr-4 font-normal">Computer and account</th>
                <th className="w-24 py-2 pr-4 font-normal">Technique</th>
                <th className="w-24 py-2 pr-4 font-normal">Estimate</th>
                <th className="w-44 py-2 pr-4 font-normal">Time</th>
              </tr>
            </thead>
            <tbody>
              {items.map((row) => (
                <Row key={row.alert_id} row={row} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {total > STEP && (
        <div className="flex items-center gap-3 border-t border-line px-4 py-2 text-sm lg:px-6">
          <button
            type="button"
            className={BUTTON}
            disabled={offset === 0}
            onClick={() => setOffset(offset - STEP)}
          >
            Previous
          </button>
          <span className="tabular-nums">
            {offset + 1} to {Math.min(offset + STEP, total)} of {total.toLocaleString('en')}
          </span>
          <button
            type="button"
            className={BUTTON}
            disabled={offset + STEP >= total}
            onClick={() => setOffset(offset + STEP)}
          >
            Next
          </button>
        </div>
      )}
    </div>
  )
}

function Row({ row }: { row: AlertRow }) {
  return (
    <tr className="border-b border-line align-top hover:bg-panel">
      <td className="py-2.5 pl-4 lg:pl-6">
        <SeverityTag severity={row.severity} />
      </td>
      <td className="py-2.5 pr-6">
        <a
          href={`#/incidents/${row.incident_id}?alert=${row.alert_id}`}
          className={`${LINK} font-semibold`}
        >
          {row.title}
        </a>
        <span
          className="mt-0.5 line-clamp-2 font-mono text-xs leading-relaxed text-muted [overflow-wrap:anywhere]"
          title={row.description}
        >
          {row.description}
        </span>
      </td>
      <td className="py-2.5 pr-4 [overflow-wrap:anywhere]">
        {row.host}
        <span className="block text-muted">{row.user ?? 'no account recorded'}</span>
      </td>
      <td className="py-2.5 pr-4">{row.techniques.join(', ')}</td>
      <td className="py-2.5 pr-4 tabular-nums">
        {estimate(row.score, row.severity)}
        {!row.shown && <span className="block text-muted">low-ranked</span>}
      </td>
      <td className="py-2.5 pr-4 tabular-nums">{dateTime(row.time)}</td>
    </tr>
  )
}

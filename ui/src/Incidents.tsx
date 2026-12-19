import { useCallback, useState } from 'react'

import {
  query,
  useApi,
  type IncidentDetail,
  type IncidentRow,
  type Page,
  type Status,
} from './api.ts'
import { IncidentView } from './IncidentView.tsx'
import { dateTime } from './logic.ts'
import {
  BUTTON,
  FilterBar,
  Notice,
  Problem,
  SeverityTag,
  TacticStrip,
  type Filters,
} from './ui.tsx'

const STEP = 50
const MOST = 500 // The API's limit for one request.

/** The queue on the left and one incident on the right. On a phone, one after the other. */
export function Incidents({
  status,
  id,
  alert,
}: {
  status: Status
  id: string | null
  alert: string | null
}) {
  const [filters, setFilters] = useState<Filters>({ q: '', severity: [], split: '', hidden: false })
  const [limit, setLimit] = useState(STEP)
  const change = useCallback((next: Filters) => {
    setFilters(next)
    setLimit(STEP)
  }, [])
  const queue = useApi<Page<IncidentRow>>(`/api/incidents${query({ ...filters, limit })}`)
  const rows = queue.data?.items ?? []
  const selected = id ?? rows[0]?.incident_id ?? null

  return (
    <div className="lg:grid lg:h-full lg:grid-cols-[25rem_minmax(0,1fr)]">
      <section
        aria-label="Queue"
        className={`${id ? 'hidden lg:flex' : 'flex'} min-h-0 flex-col border-line lg:border-r`}
      >
        <div className="border-b border-line p-4">
          <FilterBar
            filters={filters}
            onChange={change}
            searchLabel="Search title or computer"
            hiddenLabel="Include low-ranked incidents"
          />
        </div>
        {queue.error && <Problem text={queue.error} />}
        {queue.data?.total === 0 && (
          <Notice>No incident matches. Remove a filter or include low-ranked incidents.</Notice>
        )}
        <ol className="min-h-0 flex-1 overflow-y-auto" aria-busy={queue.loading}>
          {rows.map((row) => (
            <li key={row.incident_id}>
              <QueueItem row={row} selected={row.incident_id === selected} />
            </li>
          ))}
          {queue.data && queue.data.total > rows.length && (
            <li className="p-4">
              <button
                type="button"
                className={BUTTON}
                disabled={queue.loading || limit >= MOST}
                onClick={() => setLimit(Math.min(limit + STEP, MOST))}
              >
                Show more ({queue.data.total - rows.length} left)
              </button>
            </li>
          )}
        </ol>
      </section>
      <div className={`${id ? '' : 'hidden lg:block'} min-h-0 lg:overflow-y-auto`}>
        {selected && <Detail key={selected} id={selected} alert={alert} status={status} />}
      </div>
    </div>
  )
}

function QueueItem({ row, selected }: { row: IncidentRow; selected: boolean }) {
  return (
    <a
      href={`#/incidents/${row.incident_id}`}
      aria-current={selected ? 'true' : undefined}
      className="grid gap-1.5 border-b border-l-4 border-b-line border-l-transparent py-3 pr-4 pl-3 -outline-offset-2 hover:bg-panel aria-[current=true]:border-l-link aria-[current=true]:bg-select"
    >
      <span className={`font-semibold [overflow-wrap:anywhere] ${row.shown ? '' : 'text-muted'}`}>
        {row.title}
      </span>
      <span className="flex items-center gap-3">
        <SeverityTag severity={row.severity} />
        <TacticStrip tactics={row.tactics} />
        <span className="ml-auto text-sm text-muted">
          {row.alerts} {row.alerts === 1 ? 'alert' : 'alerts'}
        </span>
      </span>
      <span className="text-sm text-muted tabular-nums">{dateTime(row.start)}</span>
    </a>
  )
}

function Detail({ id, alert, status }: { id: string; alert: string | null; status: Status }) {
  const loaded = useApi<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`)
  if (loaded.error) return <Problem text={loaded.error} />
  if (!loaded.data) return null
  return <IncidentView detail={loaded.data} alert={alert} status={status} />
}

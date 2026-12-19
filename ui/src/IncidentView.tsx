import { useEffect, useState, type ReactNode } from 'react'

import { request, type IncidentDetail, type IncidentSummary, type Status } from './api.ts'
import { Lanes } from './Lanes.tsx'
import { clock, dateTime, duration, estimate, SEVERITIES } from './logic.ts'
import { Timeline } from './Timeline.tsx'
import { BUTTON, LINK, SeverityTag, Swatch } from './ui.tsx'

export function IncidentView({
  detail: loaded,
  alert,
  status,
}: {
  detail: IncidentDetail
  alert: string | null
  status: Status
}) {
  const [detail, setDetail] = useState(loaded)
  // The count lets the same alert be opened again after scrolling away.
  const [found, setFound] = useState(alert ? { id: alert, count: 1 } : null)
  const { row, incident, summary, draft } = detail
  const single = incident.timeline.length === 1

  function open(alertId: string) {
    setFound((last) => ({ id: alertId, count: (last?.count ?? 0) + 1 }))
  }
  useEffect(() => {
    if (alert) open(alert)
  }, [alert])

  return (
    <article className="max-w-6xl px-4 py-5 lg:px-8">
      <a href="#/incidents" className={`${LINK} mb-4 inline-block lg:hidden`}>
        Back to the queue
      </a>
      <h1 className="text-2xl leading-snug [overflow-wrap:anywhere]">{row.title}</h1>
      <dl className="mt-3 flex flex-wrap gap-x-8 gap-y-3 text-sm">
        <Fact name="Severity">
          <SeverityTag severity={row.severity} />
        </Fact>
        <Fact name="Model's estimate">
          {estimate(row.score, row.severity)} likely to be an attack
          {!row.shown && ', low-ranked'}
        </Fact>
        <Fact name="Started">{dateTime(incident.start)}</Fact>
        {!single && <Fact name="Lasted">{duration(incident.start, incident.end)}</Fact>}
        <Fact name={incident.users.length === 1 ? 'Account' : 'Accounts'}>
          <Accounts names={incident.users} />
        </Fact>
        <Fact name="Recording">{row.recording}</Fact>
      </dl>

      {!single && (
        <section className="mt-6 rounded-md bg-panel p-4">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
            <h2 className="text-lg">Alerts by tactic and time</h2>
            <ul aria-label="Colours" className="flex gap-4 text-sm">
              {SEVERITIES.filter((level) => incident.timeline.some((e) => e.severity === level)).map(
                (level) => (
                  <li key={level} className="flex items-center gap-1.5 capitalize">
                    <Swatch severity={level} />
                    {level}
                  </li>
                ),
              )}
            </ul>
          </div>
          <Lanes incident={incident} onOpen={open} />
        </section>
      )}

      <div className="mt-6 grid gap-x-10 gap-y-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <section>
          <h2 className="text-lg">Summary</h2>
          <p className="mt-1 max-w-[70ch] leading-relaxed [overflow-wrap:anywhere]">
            {summary.summary}
          </p>
          <p className="mt-2 max-w-[70ch] text-sm text-muted">
            {summary.source === 'llm'
              ? 'Written by a language model on this computer. Names, times and techniques were checked against the log.'
              : 'Put together from the alerts, without a language model.'}
          </p>
        </section>
        <section>
          <h2 className="text-lg">What to do next</h2>
          <ul className="mt-1 list-disc space-y-1 pl-5 marker:text-muted">
            {summary.recommended_actions.map((action) => (
              <li key={action}>{action}</li>
            ))}
          </ul>
        </section>
      </div>

      {draft && <Draft draft={draft} detail={detail} onOpen={open} />}
      {!draft && summary.source === 'template' && status.language_model && (
        <WriteDraft id={row.incident_id} model={status.language_model} onWritten={setDetail} />
      )}

      <Timeline detail={detail} found={found} events={status.data === 'full'} />
    </article>
  )
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-muted">{name}</dt>
      <dd className="mt-0.5 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

function Accounts({ names }: { names: string[] }) {
  if (names.length === 0) return 'not recorded'
  const rest = names.length - 2
  return (
    <span title={names.join('\n')}>
      {names.slice(0, 2).join(', ')}
      {rest > 0 && ` and ${rest} more`}
    </span>
  )
}

function Draft({
  draft,
  detail,
  onOpen,
}: {
  draft: IncidentSummary
  detail: IncidentDetail
  onOpen: (alertId: string) => void
}) {
  return (
    <section className="mt-6 border-l-4 border-dashed border-(--medium) pl-4">
      <h2 className="text-lg">Draft by the language model</h2>
      <p className="mt-1 max-w-[70ch] text-sm font-semibold">
        Check every sentence against the alerts. The names and times occur in the log, but the draft
        may connect them wrongly.
      </p>
      <p className="mt-3 max-w-[70ch] font-semibold [overflow-wrap:anywhere]">{draft.title}</p>
      <p className="mt-1 max-w-[70ch] leading-relaxed [overflow-wrap:anywhere]">{draft.summary}</p>
      <ol className="mt-3 space-y-1">
        {draft.timeline.map((step, index) => {
          const alert = detail.incident.timeline.find((e) => e.evidence.includes(step.evidence))
          return (
            <li key={index} className="flex gap-3">
              <button
                type="button"
                className={`${LINK} shrink-0 self-start tabular-nums`}
                onClick={() => alert && onOpen(alert.alert_id)}
                aria-label={`Show the alert at ${clock(step.time)}`}
              >
                {clock(step.time)}
              </button>
              <span className="max-w-[65ch] [overflow-wrap:anywhere]">{step.description}</span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}

function WriteDraft({
  id,
  model,
  onWritten,
}: {
  id: string
  model: string
  onWritten: (detail: IncidentDetail) => void
}) {
  const [writing, setWriting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function write() {
    setWriting(true)
    setError(null)
    try {
      onWritten(await request<IncidentDetail>(`/api/incidents/${id}/draft`, { method: 'POST' }))
    } catch (problem) {
      setError((problem as Error).message)
      setWriting(false)
    }
  }
  return (
    <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
      <button type="button" className={BUTTON} disabled={writing} onClick={write}>
        {writing ? 'Writing a draft…' : 'Write a draft'}
      </button>
      <p className="text-muted" aria-live="polite">
        {error ?? `Uses ${model} on this computer. The first one can take a minute.`}
      </p>
    </div>
  )
}

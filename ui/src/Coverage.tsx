import { useState } from 'react'

import { useApi, type TacticRow, type TechniqueCell } from './api.ts'
import { ALERT_STEPS, heat, RULE_STEPS, stepLabel, tacticName } from './logic.ts'
import { CONTROL, LINK, Problem } from './ui.tsx'

const MEASURES = {
  alerts: { name: 'Alerts', steps: ALERT_STEPS, of: (cell: TechniqueCell) => cell.alerts },
  rules: { name: 'Rules', steps: RULE_STEPS, of: (cell: TechniqueCell) => cell.rules.length },
}
type Measure = keyof typeof MEASURES

function colours(step: number) {
  return step === 0
    ? { boxShadow: 'inset 0 0 0 1px var(--muted)' }
    : { background: `var(--heat-${step})`, color: `var(--on-heat-${step})` }
}

/** The ATT&CK heatmap: what the rules cover, and where the alerts are. */
export function Coverage() {
  const loaded = useApi<TacticRow[]>('/api/techniques')
  const [measure, setMeasure] = useState<Measure>('alerts')
  const [technique, setTechnique] = useState<string | null>(null)
  if (loaded.error) return <Problem text={loaded.error} />
  if (!loaded.data) return null

  const cells = loaded.data.flatMap((row) => row.techniques)
  const selected = cells.find((cell) => cell.technique === technique) ?? null
  const rules = new Set(cells.flatMap((cell) => cell.rules)).size
  const techniques = new Set(cells.map((cell) => cell.technique)).size
  const { steps, of } = MEASURES[measure]

  return (
    <div className="px-4 py-5 lg:h-full lg:overflow-y-auto lg:px-8">
      <h1 className="text-2xl">ATT&CK coverage</h1>
      <p className="mt-1 max-w-[70ch] text-muted">
        {rules} rules detect {techniques} techniques (ATT&CK v18). Some techniques serve more than
        one tactic and appear in each. The colour does not say how well a rule detects.
      </p>
      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3 text-sm">
        <fieldset className="flex gap-1">
          <legend className="sr-only">Colour by</legend>
          {(Object.keys(MEASURES) as Measure[]).map((key) => (
            <button
              key={key}
              type="button"
              aria-pressed={measure === key}
              onClick={() => setMeasure(key)}
              className={`${CONTROL} ${measure === key ? 'border-link bg-select' : ''}`}
            >
              {MEASURES[key].name}
            </button>
          ))}
        </fieldset>
        <ul className="flex flex-wrap gap-x-4 gap-y-1">
          {[0, 1, 2, 3, 4].map((step) => (
            <li key={step} className="flex items-center gap-1.5">
              <span className="size-3.5 rounded-sm" style={colours(step)} />
              {step === 0 ? 'none' : stepLabel(steps, step - 1)}
            </li>
          ))}
        </ul>
      </div>

      <div className="mt-5 gap-8 xl:grid xl:grid-cols-[minmax(0,1fr)_20rem]">
        <dl>
          {loaded.data.map((row) => (
            <div
              key={row.tactic}
              className="grid gap-x-4 gap-y-1 border-t border-line py-1.5 sm:grid-cols-[10rem_minmax(0,1fr)]"
            >
              <dt className={`sm:pt-2.5 ${row.techniques.length ? '' : 'text-muted'}`}>
                {tacticName(row.tactic)}
              </dt>
              <dd className="flex flex-wrap gap-0.5">
                {row.techniques.length === 0 && (
                  <span className="text-sm text-muted sm:py-2.5">No rules</span>
                )}
                {row.techniques.map((cell) => (
                  <button
                    key={cell.technique}
                    type="button"
                    aria-pressed={technique === cell.technique}
                    onClick={() =>
                      setTechnique(technique === cell.technique ? null : cell.technique)
                    }
                    className="flex w-36 flex-col justify-between rounded px-2 py-1.5 text-left text-sm leading-tight -outline-offset-2 aria-pressed:outline-3 aria-pressed:outline-ink"
                    style={colours(heat(of(cell), steps))}
                  >
                    <span className="font-semibold">{cell.name}</span>
                    <span className="mt-0.5 flex w-full justify-between text-xs tabular-nums">
                      <span>{cell.technique}</span>
                      <span>{of(cell)}</span>
                    </span>
                  </button>
                ))}
              </dd>
            </div>
          ))}
        </dl>
        <section aria-live="polite" className="mt-6 border-t border-line pt-4 xl:mt-0">
          {selected ? (
            <>
              <h2 className="text-lg">{selected.name}</h2>
              <p className="text-sm text-muted">{selected.technique}</p>
              <ul className="mt-3 list-disc space-y-1 pl-5 marker:text-muted">
                {selected.rules.map((rule) => (
                  <li key={rule}>{rule}</li>
                ))}
              </ul>
              {selected.alerts > 0 ? (
                <a
                  href={`#/alerts?technique=${selected.technique}&hidden=1`}
                  className={`${LINK} mt-3 inline-block`}
                >
                  Show {selected.alerts} {selected.alerts === 1 ? 'alert' : 'alerts'}
                </a>
              ) : (
                <p className="mt-3 text-muted">No alerts in the loaded recordings.</p>
              )}
            </>
          ) : (
            <p className="text-muted">Select a technique to see its rules and alerts.</p>
          )}
        </section>
      </div>
    </div>
  )
}

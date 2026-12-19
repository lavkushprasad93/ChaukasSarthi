// Small parts that several pages share.

import { useEffect, useState, type ReactNode } from 'react'

import type { Severity, Split } from './api.ts'
import { TACTICS, tacticName } from './logic.ts'

export const CONTROL =
  'rounded border border-line bg-panel px-2 py-1.5 text-sm text-ink placeholder:text-muted'
export const BUTTON = `${CONTROL} hover:border-link disabled:opacity-50`
export const LINK = 'text-link underline decoration-1 underline-offset-2 hover:decoration-2'

// No rule of this project uses the "informational" level, so it shares the colour of "low".
export function fill(severity: Severity): { background: string; color: string } {
  const name = severity === 'informational' ? 'low' : severity
  return { background: `var(--${name})`, color: `var(--on-${name})` }
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span
      className="inline-block w-16 shrink-0 self-start rounded-sm py-0.5 text-center text-xs font-semibold capitalize"
      style={fill(severity)}
    >
      {severity}
    </span>
  )
}

export function Swatch({ severity }: { severity: Severity }) {
  return (
    <span className="size-2.5 rounded-full" style={{ background: fill(severity).background }} />
  )
}

/** One bar for each ATT&CK tactic, from first access to impact, coloured where alerts are. */
export function TacticStrip({ tactics }: { tactics: Record<string, Severity> }) {
  const label = Object.entries(tactics)
    .map(([tactic, severity]) => `${tacticName(tactic)} (${severity})`)
    .join(', ')
  return (
    <span role="img" aria-label={`Tactics: ${label}`} title={label} className="flex gap-0.5">
      {TACTICS.map((tactic) => {
        const severity = tactics[tactic]
        return (
          <span
            key={tactic}
            className="h-3.5 w-1.5 rounded-[1px]"
            style={{ background: severity ? fill(severity).background : 'var(--line)' }}
          />
        )
      })}
    </span>
  )
}

export function Notice({ children }: { children: ReactNode }) {
  return <p className="max-w-prose p-6 text-muted">{children}</p>
}

export function Problem({ text }: { text: string }) {
  return (
    <p role="alert" className="max-w-prose p-6 font-semibold">
      {text}
    </p>
  )
}

export interface Filters {
  q: string
  severity: Severity[]
  split: Split | ''
  hidden: boolean
}

// No rule is critical or informational so far, and a filter that never matches would only confuse.
const LEVELS: Severity[] = ['high', 'medium', 'low']
const SPLITS: [Split | '', string][] = [
  ['', 'All recordings'],
  ['campaign', 'APT29 campaign'],
  ['lab', 'Own lab'],
  ['test', 'Test recordings'],
  ['dev', 'Training recordings'],
]

export function FilterBar({
  filters,
  onChange,
  searchLabel,
  hiddenLabel,
}: {
  filters: Filters
  onChange: (filters: Filters) => void
  searchLabel: string
  hiddenLabel: string
}) {
  const [text, setText] = useState(filters.q)
  useEffect(() => {
    if (text === filters.q) return
    const timer = setTimeout(() => onChange({ ...filters, q: text }), 200)
    return () => clearTimeout(timer)
  }, [text, filters, onChange])

  function toggle(severity: Severity) {
    const next = filters.severity.includes(severity)
      ? filters.severity.filter((item) => item !== severity)
      : [...filters.severity, severity]
    onChange({ ...filters, severity: next })
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <input
        type="search"
        value={text}
        onChange={(event) => setText(event.target.value)}
        maxLength={200}
        placeholder={searchLabel}
        aria-label={searchLabel}
        className={`${CONTROL} min-w-44 flex-1`}
      />
      <select
        value={filters.split}
        onChange={(event) => onChange({ ...filters, split: event.target.value as Split | '' })}
        aria-label="Recordings"
        className={CONTROL}
      >
        {SPLITS.map(([value, name]) => (
          <option key={value} value={value}>
            {name}
          </option>
        ))}
      </select>
      <fieldset className="flex gap-1">
        <legend className="sr-only">Severity</legend>
        {LEVELS.map((severity) => {
          const on = filters.severity.includes(severity)
          return (
            <button
              key={severity}
              type="button"
              aria-pressed={on}
              onClick={() => toggle(severity)}
              className={`${CONTROL} flex items-center gap-1.5 capitalize ${on ? 'border-link bg-select' : ''}`}
            >
              <Swatch severity={severity} />
              {severity}
            </button>
          )
        })}
      </fieldset>
      <label className="flex cursor-pointer items-center gap-1.5 text-sm">
        <input
          type="checkbox"
          checked={filters.hidden}
          onChange={(event) => onChange({ ...filters, hidden: event.target.checked })}
        />
        {hiddenLabel}
      </label>
    </div>
  )
}

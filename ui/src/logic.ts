// Everything that can be tested without a browser.

import type { Severity, TimelineEntry } from './api.ts'

export const TACTICS = [
  'reconnaissance',
  'resource-development',
  'initial-access',
  'execution',
  'persistence',
  'privilege-escalation',
  'defense-evasion',
  'credential-access',
  'discovery',
  'lateral-movement',
  'collection',
  'command-and-control',
  'exfiltration',
  'impact',
]
export const SEVERITIES: Severity[] = ['informational', 'low', 'medium', 'high', 'critical']

export function rank(severity: Severity): number {
  return SEVERITIES.indexOf(severity)
}

export function tacticName(tactic: string): string {
  const words = tactic.replaceAll('-', ' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/** The model's part of a score. The rest is the severity. */
export function estimate(score: number, severity: Severity): string {
  return `${Math.round((score - rank(severity)) * 100)}%`
}

/** "2020-05-02 02:56:14". All times are UTC, as in the logs. */
export function dateTime(iso: string): string {
  return `${iso.slice(0, 10)} ${clock(iso)}`
}

export function clock(iso: string): string {
  return iso.slice(11, 19)
}

export function duration(start: string, end: string): string {
  const seconds = Math.round((Date.parse(end) - Date.parse(start)) / 1000)
  if (seconds < 1) return 'one moment'
  if (seconds < 60) return `${seconds} s`
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `${minutes} min`
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

export interface Mark {
  /** Where the mark sits, from 0 (start) to 1 (end). */
  position: number
  severity: Severity
  entries: TimelineEntry[]
}

/** The marks of each tactic's lane. Alerts too close to tell apart share one mark. */
export function lanes(entries: TimelineEntry[], slots: number): Map<string, Mark[]> {
  const times = entries.map((entry) => Date.parse(entry.time))
  const start = Math.min(...times)
  const span = Math.max(Math.max(...times) - start, 1)
  const count = Math.max(slots, 1)
  const found = new Map<string, Map<number, TimelineEntry[]>>()
  entries.forEach((entry, index) => {
    const slot = Math.min(Math.floor((((times[index] ?? start) - start) / span) * count), count - 1)
    for (const tactic of entry.tactics) {
      const lane = found.get(tactic) ?? new Map<number, TimelineEntry[]>()
      lane.set(slot, [...(lane.get(slot) ?? []), entry])
      found.set(tactic, lane)
    }
  })
  return new Map(
    TACTICS.filter((tactic) => found.has(tactic)).map((tactic) => [
      tactic,
      [...(found.get(tactic) ?? [])].map(([slot, inside]) => ({
        position: (slot + 0.5) / count,
        severity: highest(inside.map((entry) => entry.severity)),
        entries: inside,
      })),
    ]),
  )
}

export function highest(severities: Severity[]): Severity {
  return severities.reduce((a, b) => (rank(b) > rank(a) ? b : a), 'informational')
}

const STEPS = [1, 2, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 28800, 86400]

/** Round times between start and end, at most `most` of them. */
export function ticks(start: string, end: string, most: number): { position: number; label: string }[] {
  const [from, to] = [Date.parse(start) / 1000, Date.parse(end) / 1000]
  const span = to - from
  if (span <= 0) return []
  const step = STEPS.find((size) => span / size <= most) ?? Math.ceil(span / most)
  const found = []
  for (let time = Math.ceil(from / step) * step; time <= to; time += step) {
    const iso = new Date(time * 1000).toISOString()
    found.push({ position: (time - from) / span, label: step < 60 ? clock(iso) : iso.slice(11, 16) })
  }
  return found
}

export const ALERT_STEPS = [1, 20, 50, 100]
export const RULE_STEPS = [1, 2, 3, 4]

/** Which of the four heat colours a count gets. 0 means none. */
export function heat(count: number, steps: number[]): number {
  return steps.filter((step) => count >= step).length
}

/** "20 to 49" for a step that the next one ends, "100 or more" for the last. */
export function stepLabel(steps: number[], index: number): string {
  const [low, next] = [steps[index] ?? 0, steps[index + 1]]
  if (next === undefined) return `${low} or more`
  return next - 1 === low ? String(low) : `${low} to ${next - 1}`
}

export interface Route {
  page: 'incidents' | 'alerts' | 'coverage'
  id: string | null
  params: URLSearchParams
}

/** Read "#/incidents/abc?alert=def". Anything unknown leads to the incidents. */
export function parseRoute(hash: string): Route {
  const [path = '', search = ''] = hash.replace(/^#\/?/, '').split('?', 2)
  const [page, id] = path.split('/')
  const params = new URLSearchParams(search)
  if (page === 'alerts' || page === 'coverage') return { page, id: null, params }
  return { page: 'incidents', id: (page === 'incidents' && id) || null, params }
}

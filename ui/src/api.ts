import { useEffect, useState } from 'react'

// The same shapes as src/chaukas_sarthi/api/models.py and schema.py.
// tests/test_api/test_types.py compares the field names.

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'
export type Split = 'dev' | 'test' | 'campaign' | 'lab'

export interface Status {
  data: 'full' | 'campaign'
  incidents: number
  alerts: number
  hidden_alerts: number
  threshold: number
  language_model: string | null
}

export interface IncidentRow {
  incident_id: string
  title: string
  host: string
  start: string
  end: string
  severity: Severity
  score: number
  shown: boolean
  alerts: number
  tactics: Record<string, Severity>
  recording: string
  split: Split
}

export interface TimelineEntry {
  time: string
  alert_id: string
  title: string
  severity: Severity
  techniques: string[]
  tactics: string[]
  score: number
  user: string | null
  description: string
  evidence: string[]
}

export interface Incident {
  incident_id: string
  host: string
  users: string[]
  start: string
  end: string
  severity: Severity
  score: number
  techniques: string[]
  tactics: string[]
  timeline: TimelineEntry[]
}

export interface SummaryEvent {
  time: string
  evidence: string
  description: string
}

export interface IncidentSummary {
  incident_id: string
  source: 'llm' | 'template'
  title: string
  severity: Severity
  summary: string
  timeline: SummaryEvent[]
  attack_techniques: string[]
  recommended_actions: string[]
  confidence: 'low' | 'medium' | 'high' | null
  evidence: string[]
}

export interface IncidentDetail {
  row: IncidentRow
  incident: Incident
  hidden_alerts: string[]
  summary: IncidentSummary
  draft: IncidentSummary | null
}

export interface AlertRow {
  alert_id: string
  incident_id: string
  time: string
  title: string
  severity: Severity
  techniques: string[]
  host: string
  user: string | null
  description: string
  score: number
  shown: boolean
  split: Split
}

export interface TechniqueCell {
  technique: string
  name: string
  rules: string[]
  alerts: number
}

export interface TacticRow {
  tactic: string
  techniques: TechniqueCell[]
}

export interface Page<Item> {
  total: number
  items: Item[]
}

/** A log record. Only fields that the log held are set. */
export type LogEvent = Record<string, string | number | null | Record<string, string>>

export async function request<T>(path: string, options?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(path, options)
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error
    throw new Error('The API does not answer. Start it with "make api".')
  }
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = typeof body?.detail === 'string' ? body.detail : null
    throw new Error(detail ?? `The API answered with an error (${response.status}).`)
  }
  return body as T
}

export interface Loaded<T> {
  data: T | null
  error: string | null
  loading: boolean
}

/** Load a path. While the next one loads, the previous data stays. No path loads nothing. */
export function useApi<T>(path: string | null): Loaded<T> {
  const [state, setState] = useState<Loaded<T> & { path: string | null }>({
    path: null,
    data: null,
    error: null,
    loading: true,
  })
  useEffect(() => {
    if (path === null) return
    const controller = new AbortController()
    request<T>(path, { signal: controller.signal }).then(
      (data) => setState({ path, data, error: null, loading: false }),
      (error: Error) => {
        if (controller.signal.aborted) return
        setState({ path, data: null, error: error.message, loading: false })
      },
    )
    return () => controller.abort()
  }, [path])
  return { ...state, loading: path !== null && state.path !== path }
}

/** A query string without empty values. */
export function query(values: Record<string, string | number | boolean | string[] | null>): string {
  const params = new URLSearchParams()
  for (const [name, value] of Object.entries(values)) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item !== null && item !== '' && item !== false) params.append(name, String(item))
    }
  }
  const text = params.toString()
  return text && `?${text}`
}

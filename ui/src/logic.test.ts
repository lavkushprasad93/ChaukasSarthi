import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { Severity, TimelineEntry } from './api.ts'
import * as logic from './logic.ts'

function entry(time: string, severity: Severity, ...tactics: string[]): TimelineEntry {
  return {
    time: `2020-05-02T${time}Z`,
    alert_id: time,
    title: 'Alert',
    severity,
    techniques: [],
    tactics,
    score: 1,
    user: null,
    description: '',
    evidence: ['log#1'],
  }
}

test('lanes follow the ATT&CK order and merge alerts in the same slot', () => {
  const found = logic.lanes(
    [
      entry('10:00:00', 'low', 'impact', 'execution'),
      entry('10:00:01', 'high', 'execution'),
      entry('11:00:00', 'medium', 'execution'),
    ],
    10,
  )
  assert.deepEqual([...found.keys()], ['execution', 'impact'])
  const marks = found.get('execution') ?? []
  assert.deepEqual(
    marks.map((mark) => [mark.position, mark.severity, mark.entries.length]),
    [
      [0.05, 'high', 2],
      [0.95, 'medium', 1],
    ],
  )
})

test('alerts at one moment share one mark', () => {
  const same = entry('10:00:00', 'low', 'impact')
  assert.equal(logic.lanes([same, same], 30).get('impact')?.length, 1)
  assert.deepEqual(logic.ticks('2020-05-02T10:00:00Z', '2020-05-02T10:00:00Z', 5), [])
})

test('ticks are round times inside the incident', () => {
  const found = logic.ticks('2020-05-02T02:56:00.5Z', '2020-05-02T03:26:00.5Z', 6)
  assert.deepEqual(
    found.map((tick) => tick.label),
    ['03:00', '03:05', '03:10', '03:15', '03:20', '03:25'],
  )
  assert.ok(found.every((tick) => tick.position >= 0 && tick.position <= 1))
})

test('durations read naturally', () => {
  const from = '2020-05-02T10:00:00Z'
  assert.equal(logic.duration(from, from), 'one moment')
  assert.equal(logic.duration(from, '2020-05-02T10:00:42Z'), '42 s')
  assert.equal(logic.duration(from, '2020-05-02T11:59:50Z'), '2 h 0 min')
})

test('the estimate is the score without its severity', () => {
  assert.equal(logic.estimate(3.768827, 'high'), '77%')
  assert.equal(logic.estimate(1.04, 'low'), '4%')
})

test('heat steps and their labels agree', () => {
  assert.deepEqual([0, 1, 19, 20, 99, 100, 305].map((n) => logic.heat(n, logic.ALERT_STEPS)), [
    0, 1, 1, 2, 3, 4, 4,
  ])
  assert.deepEqual(
    logic.ALERT_STEPS.map((_, index) => logic.stepLabel(logic.ALERT_STEPS, index)),
    ['1 to 19', '20 to 49', '50 to 99', '100 or more'],
  )
  assert.equal(logic.stepLabel(logic.RULE_STEPS, 0), '1')
})

test('routes', () => {
  const route = logic.parseRoute('#/incidents/abc?alert=def')
  assert.deepEqual([route.page, route.id, route.params.get('alert')], ['incidents', 'abc', 'def'])
  assert.equal(logic.parseRoute('#/alerts?technique=T1105').params.get('technique'), 'T1105')
  assert.equal(logic.parseRoute('').page, 'incidents')
  assert.equal(logic.parseRoute('#/nonsense/x').id, null)
})

import { useEffect, useState } from 'react'

import { Alerts } from './Alerts.tsx'
import { useApi, type Status } from './api.ts'
import { Coverage } from './Coverage.tsx'
import { Incidents } from './Incidents.tsx'
import { parseRoute } from './logic.ts'
import { Problem } from './ui.tsx'

const PAGES = [
  ['incidents', 'Incidents'],
  ['alerts', 'Alerts'],
  ['coverage', 'ATT&CK coverage'],
] as const

export function App() {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const update = () => setHash(location.hash)
    addEventListener('hashchange', update)
    return () => removeEventListener('hashchange', update)
  }, [])
  const route = parseRoute(hash)
  const status = useApi<Status>('/api/status')

  return (
    <div className="flex min-h-dvh flex-col lg:h-dvh">
      <header className="flex flex-wrap items-baseline gap-x-8 gap-y-1 bg-band px-4 py-3 text-white lg:px-6">
        <p className="text-xl font-semibold">
          <span className="font-sign">Chaukas Sarthi</span>{' '}
          <span lang="hi" className="ml-1 text-base font-normal text-white/75">
            चौकस सारथी
          </span>
        </p>
        <nav className="flex gap-5">
          {PAGES.map(([page, name]) => (
            <a
              key={page}
              href={`#/${page}`}
              aria-current={route.page === page ? 'page' : undefined}
              className="border-b-2 border-transparent pb-0.5 text-white/75 outline-white hover:text-white aria-[current=page]:border-white aria-[current=page]:text-white"
            >
              {name}
            </a>
          ))}
        </nav>
        {status.data && (
          <p className="text-sm text-white/75 lg:ml-auto">
            {status.data.incidents.toLocaleString('en')} incidents from{' '}
            {status.data.alerts.toLocaleString('en')} alerts in recorded logs. Times are UTC.
          </p>
        )}
      </header>
      {status.data?.data === 'campaign' && (
        <p className="border-b border-line bg-select px-4 py-2 text-sm lg:px-6">
          Only the APT29 incidents that come with the repository are loaded. For all recordings, run{' '}
          <code className="font-mono">make data</code> and{' '}
          <code className="font-mono">make eval</code>, then start the API again.
        </p>
      )}
      <main className="min-h-0 flex-1">
        {status.error ? (
          <Problem text={status.error} />
        ) : !status.data ? null : route.page === 'alerts' ? (
          <Alerts key={hash} params={route.params} />
        ) : route.page === 'coverage' ? (
          <Coverage />
        ) : (
          <Incidents status={status.data} id={route.id} alert={route.params.get('alert')} />
        )}
      </main>
    </div>
  )
}

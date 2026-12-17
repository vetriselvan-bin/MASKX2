import { Bar, BarChart, CartesianGrid, ResponsiveContainer, XAxis, YAxis } from 'recharts'
import { Database, Lock, ShieldCheck, ShieldAlert } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import StatusBadge from '../components/ui/StatusBadge'
import { useBackendHealth } from '../hooks/useBackendHealth'

// Empty on purpose: no scan has run yet, so there is nothing to chart (and no fabricated numbers).
const NO_DATA: { level: string; columns: number }[] = [
  { level: 'PII_HIGH', columns: 0 },
  { level: 'FINANCIAL_CONFIDENTIAL', columns: 0 },
]

export default function DashboardPage() {
  const health = useBackendHealth()

  const stats = [
    { label: 'Sensitive columns', value: '—', icon: Lock },
    { label: 'Databases connected', value: '—', icon: Database },
    { label: 'Masked queries (24h)', value: '—', icon: ShieldCheck },
    { label: 'Open alerts', value: '—', icon: ShieldAlert },
  ]

  return (
    <div data-testid="page-dashboard">
      <PageHeader
        title="Dashboard"
        description="Overview of data-protection status. Metrics appear once scanning, masking and monitoring are implemented in later phases."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map(({ label, value, icon: Icon }) => (
          <div key={label} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-500">{label}</p>
              <Icon className="h-5 w-5 text-brand-500" aria-hidden="true" />
            </div>
            <p className="mt-2 text-3xl font-semibold text-slate-900">{value}</p>
            <p className="mt-1 text-xs text-slate-400">Not available yet</p>
          </div>
        ))}
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-900">Sensitive columns by level</h3>
          <p className="text-xs text-slate-500">Placeholder chart (Recharts). No scan data yet.</p>
          <div className="mt-4 h-56" data-testid="placeholder-chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={NO_DATA}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="level" tick={{ fontSize: 12 }} />
                <YAxis allowDecimals={false} domain={[0, 10]} tick={{ fontSize: 12 }} />
                <Bar dataKey="columns" fill="#6366f1" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-900">System status</h3>
          <dl className="mt-4 space-y-3 text-sm">
            <div className="flex items-center justify-between">
              <dt className="text-slate-500">Backend API</dt>
              <dd>
                {health.state === 'online' && <StatusBadge tone="green">Online</StatusBadge>}
                {health.state === 'offline' && <StatusBadge tone="red">Offline</StatusBadge>}
                {health.state === 'loading' && <StatusBadge>Checking…</StatusBadge>}
              </dd>
            </div>
            {health.state === 'online' && (
              <>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Environment</dt>
                  <dd className="font-medium text-slate-800">{health.data.environment}</dd>
                </div>
                {Object.entries(health.data.databases).map(([name, db]) => (
                  <div key={name} className="flex items-center justify-between">
                    <dt className="text-slate-500">{name.replace(/_/g, ' ')}</dt>
                    <dd>
                      <StatusBadge tone={db.configured ? 'indigo' : 'amber'}>
                        {db.configured ? 'configured' : 'not configured'} · not tested
                      </StatusBadge>
                    </dd>
                  </div>
                ))}
              </>
            )}
          </dl>
          {health.state === 'offline' && (
            <p className="mt-3 text-xs text-red-600">
              Cannot reach the backend. Start it with the command in the README.
            </p>
          )}
        </section>
      </div>
    </div>
  )
}

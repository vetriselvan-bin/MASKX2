import { levelClass, statusClass, type PolicyStatus, type RiskLevelName } from '../../lib/riskPolicies'

const base = 'inline-flex items-center rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset'

export function StatusBadge({ status }: { status: PolicyStatus }) {
  return <span className={`${base} ${statusClass[status]}`}>{status}</span>
}

export function LevelBadge({ level }: { level: RiskLevelName }) {
  return <span className={`${base} ${levelClass[level]}`}>{level}</span>
}

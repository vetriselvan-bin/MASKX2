import PlaceholderPage from './PlaceholderPage'

export default function SensitiveColumnsPage() {
  return (
    <PlaceholderPage
      title="Sensitive Columns"
      description="Review columns tagged PII_HIGH or FINANCIAL_CONFIDENTIAL."
      plannedPhase="Phase 3 - PII scanner"
      note="Scan results, confidence scores and manual overrides will be listed here."
    />
  )
}

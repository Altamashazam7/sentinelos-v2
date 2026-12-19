import { IncidentList } from '../components/IncidentList';
import { RoiScorecard } from '../components/RoiScorecard';

export function DashboardPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Operations Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Evidence-driven incident remediation: diagnose, patch, validate red→green, then wait
            for human approval before opening a pull request.
          </p>
        </div>
      </div>
      <RoiScorecard />
      <IncidentList />
    </div>
  );
}

import { BrandHero } from '../components/BrandHero';
import { IncidentList } from '../components/IncidentList';
import { RoiScorecard } from '../components/RoiScorecard';

const PIPELINE_STEPS = [
  'Ingest',
  'Diagnose',
  'Patch & Validate',
  'Human Gate',
  'PR',
];

export function DashboardPage() {
  return (
    <div className="space-y-6">
      <BrandHero>
        <p className="max-w-2xl text-sm leading-6 text-slate-400">
          Connect GitHub + Sentry. SentinelOS investigates real evidence, generates a minimal fix
          with a regression test, proves red→green inside an isolated sandbox, and waits for an
          engineer before opening a review-ready pull request.
        </p>
        <ul className="mt-4 flex flex-wrap items-center gap-2" aria-label="Deterministic pipeline">
          {PIPELINE_STEPS.map((step, index) => (
            <li key={step} className="flex items-center gap-2">
              <span className="rounded-lg border border-slate-700/80 bg-slate-950/60 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-300">
                {step}
              </span>
              {index < PIPELINE_STEPS.length - 1 ? (
                <span className="text-slate-600" aria-hidden="true">
                  →
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      </BrandHero>
      <RoiScorecard />
      <IncidentList />
    </div>
  );
}

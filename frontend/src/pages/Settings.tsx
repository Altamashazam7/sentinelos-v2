import { Settings as SettingsPanel } from '../components/Settings';

export function SettingsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Settings</h1>
        <p className="mt-1 text-sm text-slate-400">
          Organization plan quota, model and sandbox routing, privacy tracing controls and
          integration status. Secrets stay on the backend.
        </p>
      </div>
      <SettingsPanel />
    </div>
  );
}

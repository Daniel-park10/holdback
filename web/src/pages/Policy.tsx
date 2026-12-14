import { useEffect, useState } from 'react';
import { ApiError, Policy, api } from '../api';
import { useLoad } from '../useLoad';

export default function PolicyPage({ onAuthError }: { onAuthError: () => void }) {
  const { data, error } = useLoad(() => api.policy(), [], onAuthError);
  const [draft, setDraft] = useState<Policy | null>(null);
  const [message, setMessage] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (data) setDraft(data);
  }, [data]);

  if (error) return <p className="error">{error}</p>;
  if (!draft) return <p className="muted">Loading...</p>;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setMessage('');
    setSaveError('');
    try {
      setDraft(await api.savePolicy(draft));
      setMessage('Policy saved. It is used from the next request.');
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onAuthError();
      setSaveError(err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  const toggle = (key: keyof Omit<Policy, 'cooldown_hours'>) => setDraft({ ...draft, [key]: !draft[key] });

  return (
    <section>
      <header className="page-header">
        <div>
          <h1>Policy</h1>
          <p className="muted">These rules are checked for every npm and PyPI version that goes through this proxy.</p>
        </div>
      </header>
      <form className="card form" onSubmit={save}>
        <label htmlFor="cooldown">Cooldown (hours)</label>
        <input
          id="cooldown"
          type="number"
          min={0}
          max={8760}
          value={draft.cooldown_hours}
          onChange={(e) => setDraft({ ...draft, cooldown_hours: Number(e.target.value) })}
        />
        <p className="hint">
          A version published less than this many hours ago is hidden from clients. Bad releases are often reported and removed
          within a few days, so waiting a little keeps them out of your builds. Use 0 to turn this off.
        </p>

        <Toggle checked={draft.block_malicious} onChange={() => toggle('block_malicious')} label="Hold back versions reported as malicious on OSV">
          Checks osv.dev for MAL- advisories. Results are cached for one hour. An exemption cannot override this.
        </Toggle>
        <Toggle
          checked={draft.block_new_install_scripts}
          onChange={() => toggle('block_new_install_scripts')}
          label="Hold back npm versions that add an install script"
        >
          Applies when a version has a preinstall, install or postinstall script and the version before it did not. Many npm
          attacks run their code this way.
        </Toggle>
        <Toggle checked={draft.block_deprecated} onChange={() => toggle('block_deprecated')} label="Hold back deprecated npm versions">
          Off by default, because a lot of projects still use deprecated versions.
        </Toggle>

        {saveError && <p className="error">{saveError}</p>}
        {message && <p className="success">{message}</p>}
        <div>
          <button type="submit" disabled={saving}>
            {saving ? 'Saving...' : 'Save policy'}
          </button>
        </div>
      </form>
    </section>
  );
}

function Toggle(props: { checked: boolean; onChange: () => void; label: string; children: React.ReactNode }) {
  return (
    <div className="toggle">
      <label>
        <input type="checkbox" checked={props.checked} onChange={props.onChange} />
        {props.label}
      </label>
      <p className="hint">{props.children}</p>
    </div>
  );
}

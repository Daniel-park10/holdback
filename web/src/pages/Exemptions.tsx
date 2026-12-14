import { useState } from 'react';
import { ApiError, api, formatDate } from '../api';
import { useLoad } from '../useLoad';

export default function Exemptions({ onAuthError }: { onAuthError: () => void }) {
  const { data, error, reload } = useLoad(() => api.exemptions(), [], onAuthError);
  const [form, setForm] = useState({ ecosystem: 'npm', package: '', version: '', note: '' });
  const [formError, setFormError] = useState('');
  const [busy, setBusy] = useState(false);

  const handle = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setFormError('');
    try {
      await fn();
      await reload();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onAuthError();
      else setFormError(err instanceof Error ? err.message : 'Request failed');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await handle(() => api.addExemption({ ...form, version: form.version.trim() || '*' }));
    if (ok) setForm({ ...form, package: '', version: '', note: '' });
  };

  return (
    <section>
      <header className="page-header">
        <div>
          <h1>Exemptions</h1>
          <p className="muted">
            Allow a version that the policy would hold back, for example an urgent security fix. Leave the version empty or use *
            to allow every version of the package.
          </p>
        </div>
      </header>
      <form className="card filters" onSubmit={add}>
        <label>
          Ecosystem
          <select value={form.ecosystem} onChange={(e) => setForm({ ...form, ecosystem: e.target.value })}>
            <option value="npm">npm</option>
            <option value="PyPI">PyPI</option>
          </select>
        </label>
        <label className="grow">
          Package
          <input required value={form.package} onChange={(e) => setForm({ ...form, package: e.target.value })} placeholder="lodash" />
        </label>
        <label>
          Version
          <input value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="*" />
        </label>
        <label className="grow">
          Note
          <input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="Reason" />
        </label>
        <button type="submit" disabled={busy || !form.package.trim()}>
          Add
        </button>
      </form>
      {(error || formError) && <p className="error">{error || formError}</p>}
      <div className="card table-card">
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>Note</th>
              <th>Added</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((e) => (
              <tr key={e.id}>
                <td>
                  <span className="tag">{e.ecosystem}</span> {e.package}
                </td>
                <td className="mono">{e.version}</td>
                <td>{e.note || <span className="muted">-</span>}</td>
                <td>{formatDate(e.created_at)}</td>
                <td className="num">
                  <button className="link danger" disabled={busy} onClick={() => handle(() => api.deleteExemption(e.id))}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
            {data?.length === 0 && (
              <tr>
                <td colSpan={5} className="muted center">
                  No exemptions.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

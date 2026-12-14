import { useState } from 'react';
import { api, formatDate, reasonLabels } from '../api';
import { useLoad } from '../useLoad';

const PAGE = 50;

export default function Decisions({ onAuthError }: { onAuthError: () => void }) {
  const [status, setStatus] = useState('blocked');
  const [ecosystem, setEcosystem] = useState('');
  const [query, setQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const { data, error, loading } = useLoad(
    () => api.decisions({ status, ecosystem, q: query, limit: PAGE, offset }),
    [status, ecosystem, query, offset],
    onAuthError,
  );

  const total = data?.total ?? 0;

  return (
    <section>
      <header className="page-header">
        <div>
          <h1>Decisions</h1>
          <p className="muted">Every version the firewall served or held back. Repeated requests are counted, not repeated.</p>
        </div>
      </header>
      <div className="filters card">
        <label>
          Status
          <select value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
            <option value="blocked">Held back</option>
            <option value="allowed">Allowed</option>
            <option value="">All</option>
          </select>
        </label>
        <label>
          Ecosystem
          <select value={ecosystem} onChange={(e) => { setEcosystem(e.target.value); setOffset(0); }}>
            <option value="">All</option>
            <option value="npm">npm</option>
            <option value="PyPI">PyPI</option>
          </select>
        </label>
        <label className="grow">
          Package
          <input value={query} placeholder="Search by name" onChange={(e) => { setQuery(e.target.value); setOffset(0); }} />
        </label>
      </div>
      {error && <p className="error">{error}</p>}
      <div className="card table-card">
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>Result</th>
              <th>Published</th>
              <th className="num">Requests</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {data?.items.map((d) => (
              <tr key={`${d.ecosystem}/${d.package}@${d.version}`}>
                <td>
                  <span className="tag">{d.ecosystem}</span> {d.package}
                </td>
                <td className="mono">{d.version}</td>
                <td>
                  {d.allowed ? (
                    <span className={`badge ${d.exempted ? 'exempt' : 'ok'}`}>{d.exempted ? 'Exempted' : 'Allowed'}</span>
                  ) : (
                    <span className="badge bad">{d.reasons.map((r) => reasonLabels[r] ?? r).join(', ')}</span>
                  )}
                </td>
                <td>{formatDate(d.published)}</td>
                <td className="num">{d.hits}</td>
                <td>{formatDate(d.last_seen)}</td>
              </tr>
            ))}
            {!loading && data?.items.length === 0 && (
              <tr>
                <td colSpan={6} className="muted center">
                  No decisions match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="pager">
        <span className="muted">
          {total === 0 ? '0' : `${offset + 1}-${Math.min(offset + PAGE, total)}`} of {total}
        </span>
        <button className="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
          Previous
        </button>
        <button className="secondary" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
          Next
        </button>
      </div>
    </section>
  );
}

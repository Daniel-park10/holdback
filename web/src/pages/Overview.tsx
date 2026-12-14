import { api, formatDate, reasonLabels } from '../api';
import { useLoad } from '../useLoad';

export default function Overview({ onAuthError }: { onAuthError: () => void }) {
  const { data, error, loading, reload } = useLoad(() => api.stats(), [], onAuthError);

  return (
    <section>
      <header className="page-header">
        <div>
          <h1>Overview</h1>
          <p className="muted">Package versions that were held back and the reason for each.</p>
        </div>
        <button className="secondary" onClick={reload} disabled={loading}>
          Refresh
        </button>
      </header>
      {error && <p className="error">{error}</p>}
      {data && (
        <>
          <div className="stats">
            <Stat label="Held back, last 24 hours" value={data.blocked_24h} tone="warn" />
            <Stat label="Allowed, last 24 hours" value={data.allowed_24h} />
            <Stat label="Held back, all time" value={data.blocked_total} />
          </div>
          <div className="grid-2">
            <div className="card">
              <h2>By reason</h2>
              {Object.keys(data.by_reason).length === 0 ? (
                <p className="muted">Nothing held back yet.</p>
              ) : (
                <ul className="bars">
                  {Object.entries(data.by_reason)
                    .sort((a, b) => b[1] - a[1])
                    .map(([reason, count]) => (
                      <li key={reason}>
                        <span>{reasonLabels[reason] ?? reason}</span>
                        <strong>{count}</strong>
                      </li>
                    ))}
                </ul>
              )}
            </div>
            <div className="card">
              <h2>Recently held back</h2>
              {data.top_blocked.length === 0 ? (
                <p className="muted">Nothing held back yet.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Reason</th>
                      <th>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_blocked.map((d) => (
                      <tr key={`${d.ecosystem}/${d.package}@${d.version}`}>
                        <td>
                          <span className="tag">{d.ecosystem}</span> {d.package}@{d.version}
                        </td>
                        <td>{d.reasons.map((r) => reasonLabels[r] ?? r).join(', ')}</td>
                        <td>{formatDate(d.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: 'warn' }) {
  return (
    <div className={`card stat ${tone ?? ''}`}>
      <span className="muted">{label}</span>
      <strong>{value.toLocaleString()}</strong>
    </div>
  );
}

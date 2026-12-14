import { useCallback, useEffect, useState } from 'react';
import { ApiError, api, getToken, setToken } from './api';
import Overview from './pages/Overview';
import Decisions from './pages/Decisions';
import PolicyPage from './pages/Policy';
import Exemptions from './pages/Exemptions';

type Page = 'overview' | 'decisions' | 'policy' | 'exemptions';

const pages: { id: Page; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'decisions', label: 'Decisions' },
  { id: 'policy', label: 'Policy' },
  { id: 'exemptions', label: 'Exemptions' },
];

function pageFromHash(): Page {
  const h = window.location.hash.replace('#/', '') as Page;
  return pages.some((p) => p.id === h) ? h : 'overview';
}

export default function App() {
  const [authed, setAuthed] = useState(Boolean(getToken()));
  const [page, setPage] = useState<Page>(pageFromHash());

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const logout = useCallback(() => {
    setToken('');
    setAuthed(false);
  }, []);

  if (!authed) return <Login onLogin={() => setAuthed(true)} />;


  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">Holdback</div>
        <nav>
          {pages.map((p) => (
            <a key={p.id} href={`#/${p.id}`} className={page === p.id ? 'active' : ''}>
              {p.label}
            </a>
          ))}
        </nav>
        <button className="link" onClick={logout}>
          Sign out
        </button>
      </aside>
      <main className="content">
        {page === 'overview' && <Overview onAuthError={logout} />}
        {page === 'decisions' && <Decisions onAuthError={logout} />}
        {page === 'policy' && <PolicyPage onAuthError={logout} />}
        {page === 'exemptions' && <Exemptions onAuthError={logout} />}
      </main>
    </div>
  );
}

function Login({ onLogin }: { onLogin: () => void }) {
  const [token, setValue] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setToken(token.trim());
    try {
      await api.policy();
      onLogin();
    } catch (err) {
      setToken('');
      setError(err instanceof ApiError ? err.message : 'Could not reach the server');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form onSubmit={submit} className="card">
        <h1>Holdback</h1>
        <p className="muted">Package firewall for npm and PyPI. Enter the admin token to open the dashboard.</p>
        <label htmlFor="token">Admin token</label>
        <input id="token" type="password" autoComplete="off" value={token} onChange={(e) => setValue(e.target.value)} required />
        {error && <p className="error">{error}</p>}
        <button type="submit" disabled={busy || !token.trim()}>
          {busy ? 'Checking...' : 'Sign in'}
        </button>
      </form>
    </div>
  );
}

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import App from './App';

function mockFetch(handler: (url: string, init?: RequestInit) => { status: number; body: unknown }) {
  globalThis.fetch = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const { status, body } = handler(String(url), init);
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  }) as typeof fetch;
}

beforeEach(() => {
  sessionStorage.clear();
  window.location.hash = '';
});

test('rejects a wrong token and keeps the login form', async () => {
  mockFetch(() => ({ status: 401, body: { error: 'missing or wrong admin token' } }));
  render(<App />);
  fireEvent.change(screen.getByLabelText('Admin token'), { target: { value: 'nope' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(await screen.findByText('missing or wrong admin token')).toBeTruthy();
  expect(sessionStorage.getItem('holdback.token')).toBeNull();
});

test('signs in and shows the overview numbers', async () => {
  mockFetch((url) => {
    if (url.startsWith('/api/policy')) return { status: 200, body: { cooldown_hours: 72, block_malicious: true, block_new_install_scripts: true, block_deprecated: false } };
    if (url.startsWith('/api/stats'))
      return {
        status: 200,
        body: {
          blocked_24h: 4,
          allowed_24h: 120,
          blocked_total: 9,
          by_reason: { cooldown: 7, malicious: 2 },
          top_blocked: [{ ecosystem: 'npm', package: 'left-pad', version: '9.9.9', allowed: false, exempted: false, reasons: ['cooldown'], hits: 3, first_seen: '', last_seen: '' }],
        },
      };
    return { status: 404, body: {} };
  });
  render(<App />);
  fireEvent.change(screen.getByLabelText('Admin token'), { target: { value: 'secret-token-123456' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  await waitFor(() => expect(screen.getByRole('heading', { name: 'Overview' })).toBeTruthy());
  expect(await screen.findByText('120')).toBeTruthy();
  expect(screen.getByText('left-pad@9.9.9')).toBeTruthy();
  expect(screen.getByText('Malicious (OSV)')).toBeTruthy();
});

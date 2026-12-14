export type Policy = {
  cooldown_hours: number;
  block_malicious: boolean;
  block_new_install_scripts: boolean;
  block_deprecated: boolean;
};

export type DecisionRow = {
  ecosystem: string;
  package: string;
  version: string;
  allowed: boolean;
  exempted: boolean;
  reasons: string[];
  published?: string;
  hits: number;
  first_seen: string;
  last_seen: string;
};

export type Stats = {
  blocked_24h: number;
  allowed_24h: number;
  blocked_total: number;
  by_reason: Record<string, number>;
  top_blocked: DecisionRow[];
};

export type Exemption = {
  id: number;
  ecosystem: string;
  package: string;
  version: string;
  note: string;
  created_at: string;
};

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const TOKEN_KEY = 'holdback.token';

export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? '';
}

export function setToken(token: string): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${getToken()}`,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? `Request failed (${res.status})`);
  return data as T;
}

export const api = {
  stats: () => request<Stats>('GET', '/api/stats'),
  decisions: (params: { status?: string; ecosystem?: string; q?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    return request<{ items: DecisionRow[]; total: number }>('GET', `/api/decisions?${qs}`);
  },
  policy: () => request<Policy>('GET', '/api/policy'),
  savePolicy: (p: Policy) => request<Policy>('PUT', '/api/policy', p),
  exemptions: () => request<Exemption[]>('GET', '/api/exemptions'),
  addExemption: (e: Pick<Exemption, 'ecosystem' | 'package' | 'version' | 'note'>) =>
    request<Exemption>('POST', '/api/exemptions', e),
  deleteExemption: (id: number) => request<void>('DELETE', `/api/exemptions/${id}`),
};

export const reasonLabels: Record<string, string> = {
  cooldown: 'Too new',
  malicious: 'Malicious (OSV)',
  'new-install-script': 'New install script',
  deprecated: 'Deprecated',
};

export function formatDate(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

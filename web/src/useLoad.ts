import { useCallback, useEffect, useState } from 'react';
import { ApiError } from './api';

// useLoad runs a request, tracks loading and error state, and signs the user
// out when the server rejects the token.
export function useLoad<T>(load: () => Promise<T>, deps: unknown[], onAuthError: () => void) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const run = useCallback(load, deps);

  const reload = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      setData(await run());
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onAuthError();
        return;
      }
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setLoading(false);
    }
  }, [run, onAuthError]);

  useEffect(() => {
    reload();
  }, [reload]);

  return { data, error, loading, reload };
}

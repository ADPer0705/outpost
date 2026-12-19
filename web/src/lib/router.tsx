import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';

export type RoutePath = '/' | '/approvals' | '/audit' | '/upstreams' | '/access' | '/system';

interface RouterContextValue {
  pathname: RoutePath;
  search: string;
  navigate: (to: string, opts?: { replace?: boolean }) => void;
  setQueryParam: (key: string, value: string | null) => void;
  getQueryParam: (key: string, fallback?: string) => string;
}

const VALID_ROUTES = new Set<RoutePath>([
  '/',
  '/approvals',
  '/audit',
  '/upstreams',
  '/access',
  '/system',
]);

function normalizePath(raw: string): RoutePath {
  const clean = raw.split('?')[0].split('#')[0] || '/';
  if (VALID_ROUTES.has(clean as RoutePath)) {
    return clean as RoutePath;
  }
  return '/';
}

const RouterContext = createContext<RouterContextValue | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState(() => ({
    pathname: normalizePath(window.location.pathname),
    search: window.location.search,
  }));

  useEffect(() => {
    const onPopState = () => {
      setLoc({
        pathname: normalizePath(window.location.pathname),
        search: window.location.search,
      });
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = useCallback((to: string, opts?: { replace?: boolean }) => {
    const url = new URL(to, window.location.origin);
    const nextPath = normalizePath(url.pathname);
    const nextSearch = url.search;
    const target = nextPath + nextSearch;
    if (opts?.replace) {
      window.history.replaceState(null, '', target);
    } else {
      window.history.pushState(null, '', target);
    }
    setLoc({ pathname: nextPath, search: nextSearch });
  }, []);

  const setQueryParam = useCallback((key: string, value: string | null) => {
    const params = new URLSearchParams(window.location.search);
    if (value === null || value === '') {
      params.delete(key);
    } else {
      params.set(key, value);
    }
    const qs = params.toString();
    const target = normalizePath(window.location.pathname) + (qs ? `?${qs}` : '');
    window.history.replaceState(null, '', target);
    setLoc({
      pathname: normalizePath(window.location.pathname),
      search: qs ? `?${qs}` : '',
    });
  }, []);

  const getQueryParam = useCallback(
    (key: string, fallback = '') => {
      const params = new URLSearchParams(loc.search);
      return params.get(key) ?? fallback;
    },
    [loc.search],
  );

  return (
    <RouterContext.Provider
      value={{
        pathname: loc.pathname,
        search: loc.search,
        navigate,
        setQueryParam,
        getQueryParam,
      }}
    >
      {children}
    </RouterContext.Provider>
  );
}

export function useRouter(): RouterContextValue {
  const ctx = useContext(RouterContext);
  if (!ctx) {
    throw new Error('useRouter must be used within RouterProvider');
  }
  return ctx;
}

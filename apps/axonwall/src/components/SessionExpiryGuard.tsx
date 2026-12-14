'use client';

import { useEffect, useRef, useState } from 'react';

const SESSION_PROBE_THROTTLE_MS = 30_000;

function hasNextActionHeader(input: RequestInfo | URL, init?: RequestInit): boolean {
  const checkHeaders = (h: HeadersInit | undefined): boolean => {
    if (!h) return false;
    if (h instanceof Headers) return h.has('next-action');
    if (Array.isArray(h)) return h.some(([k]) => k.toLowerCase() === 'next-action');
    return Object.keys(h).some((k) => k.toLowerCase() === 'next-action');
  };
  if (checkHeaders(init?.headers)) return true;
  if (typeof Request !== 'undefined' && input instanceof Request) {
    return input.headers.has('next-action');
  }
  return false;
}

/**
 * Monitors client sessions across all `(console)` pages.
 * Detects expired sessions on `/api/*` 401s, Next.js Server Action failures,
 * `Unauthorized` unhandled rejections, and tab refocus/visibility checks, then
 * notifies the operator and redirects to `/login?error=session_expired`.
 */
export function SessionExpiryGuard() {
  const [loggedOut, setLoggedOut] = useState(false);
  const redirectingRef = useRef(false);
  const lastProbeRef = useRef(0);

  useEffect(() => {
    const origFetch = window.fetch.bind(window);

    const triggerLogout = () => {
      if (redirectingRef.current || window.location.pathname.startsWith('/login')) {
        return;
      }
      redirectingRef.current = true;
      setLoggedOut(true);
      window.setTimeout(() => {
        window.location.assign('/login?error=session_expired');
      }, 800);
    };

    const probeSession = async (force = false) => {
      if (redirectingRef.current || window.location.pathname.startsWith('/login')) {
        return;
      }
      const now = Date.now();
      if (!force && now - lastProbeRef.current < SESSION_PROBE_THROTTLE_MS) {
        return;
      }
      lastProbeRef.current = now;
      try {
        const probeRes = await origFetch('/api/auth/session', { cache: 'no-store' });
        if (probeRes.status === 401) {
          triggerLogout();
        }
      } catch {
        // Network errors during background probe should not force logout
      }
    };

    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await origFetch(input, init);
      if (redirectingRef.current || window.location.pathname.startsWith('/login')) {
        return res;
      }

      const url =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.pathname
            : input.url;
      const isLocalApi =
        url.startsWith('/api/') ||
        (url.startsWith(window.location.origin) &&
          new URL(url).pathname.startsWith('/api/'));

      if (res.status === 401 && isLocalApi) {
        triggerLogout();
      } else if (
        hasNextActionHeader(input, init) &&
        (res.status === 401 || res.status === 500)
      ) {
        void probeSession(true);
      }

      return res;
    };

    const onFocus = () => {
      void probeSession(false);
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void probeSession(false);
      }
    };

    const onUnhandledRejection = (event: PromiseRejectionEvent) => {
      const msg =
        event.reason instanceof Error
          ? event.reason.message
          : typeof event.reason === 'object' && event.reason !== null && 'message' in event.reason
            ? String((event.reason as { message?: unknown }).message)
            : '';
      if (msg === 'Unauthorized') {
        void probeSession(true);
      }
    };

    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('unhandledrejection', onUnhandledRejection);

    return () => {
      window.fetch = origFetch;
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('unhandledrejection', onUnhandledRejection);
    };
  }, []);

  if (!loggedOut) return null;

  return (
    <div
      role="alert"
      className="fixed top-4 left-1/2 -translate-x-1/2 z-50 rounded-lg border border-amber-500/50 bg-amber-950/95 px-4 py-2.5 text-sm font-medium text-amber-100 shadow-lg"
    >
      You have been logged out (session expired). Redirecting to login...
    </div>
  );
}

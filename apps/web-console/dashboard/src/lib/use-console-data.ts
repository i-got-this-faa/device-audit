"use client";

import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";

export type RequestState<T> =
  | { kind: "loading" }
  | { kind: "error"; status: number }
  | { kind: "data"; value: T };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function useConsoleData<T>(url: string, read: (value: unknown) => T | undefined, keepQueryResults = false) {
  const { revision, session, sessionExpired } = useConsoleWorkspace();
  const [result, setResult] = useState<{ url: string; state: RequestState<T> }>();
  const [reload, setReload] = useState(0);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    function finish(state: RequestState<T>) {
      if (!signal.aborted) setResult({ url, state });
    }
    setPending(true);
    void (async () => {
      try {
        const response = await fetch(url, {
          cache: "no-store", credentials: "same-origin", signal,
          headers: { Accept: "application/json" },
        });
        if (signal.aborted) return;
        if (response.status === 401) {
          sessionExpired();
          return;
        }
        const raw: unknown = response.headers.get("Content-Type")?.includes("application/json")
          ? await response.json() : undefined;
        const value = read(raw);
        finish(value === undefined ? { kind: "error", status: response.status } : { kind: "data", value });
      } catch {
        finish({ kind: "error", status: 0 });
      } finally {
        if (!signal.aborted) setPending(false);
      }
    })();
    return () => controller.abort();
  }, [url, revision, reload, read, session.subject, session.role, sessionExpired]);

  const current = result?.url === url;
  const sameEndpoint = keepQueryResults && result?.state.kind === "data" && result.url.split("?")[0] === url.split("?")[0];
  const state: RequestState<T> = current || sameEndpoint ? result.state : { kind: "loading" };
  return { state, refresh: () => setReload(n => n + 1), pending: pending || !current };
}

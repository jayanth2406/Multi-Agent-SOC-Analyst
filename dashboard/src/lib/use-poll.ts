"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/** Load data on mount and again every `intervalMs` while `active(data)` is true. */
export function usePoll<T>(load: () => Promise<T>, active: (d: T) => boolean = () => false, intervalMs = 1500) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loadRef = useRef(load);
  const activeRef = useRef(active);
  useEffect(() => {
    loadRef.current = load;
    activeRef.current = active;
  });

  const refresh = useCallback(async () => {
    try {
      const d = await loadRef.current();
      setData(d);
      setError(null);
      return d;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return null;
    }
  }, []);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      const d = await refresh();
      if (!stop && (d === null || activeRef.current(d))) timer = setTimeout(tick, intervalMs);
    };
    void tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [refresh, intervalMs]);

  return { data, error, refresh };
}

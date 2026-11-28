import { useEffect, useRef, useState } from "react";

// One eased object feeds every animated figure. setInterval keeps running when
// the webview is hidden, unlike requestAnimationFrame.
const TICK_MS = 50;
const RATE = 0.16;

export type Kpi = {
  replay: number;
  alertRate: number;
  p95: number;
  p50: number;
  cap: number;
  flows: number;
  alerts: number;
  suppressed: number;
};

export function useEased<T extends Record<string, number>>(target: T): T {
  const want = useRef(target);
  want.current = target;
  const cur = useRef<Record<string, number>>({});
  const [shown, setShown] = useState<Record<string, number>>({});

  useEffect(() => {
    const id = window.setInterval(() => {
      const next = { ...cur.current };
      let moved = false;
      for (const key of Object.keys(want.current)) {
        const to = want.current[key];
        const from = next[key] ?? 0;
        const diff = to - from;
        if (Math.abs(diff) > Math.max(0.02, Math.abs(to) * 0.001)) {
          next[key] = from + diff * RATE;
          moved = true;
        } else if (from !== to) {
          next[key] = to;
          moved = true;
        }
      }
      if (moved) {
        cur.current = next;
        setShown(next);
      }
    }, TICK_MS);
    return () => window.clearInterval(id);
  }, []);

  return shown as T;
}

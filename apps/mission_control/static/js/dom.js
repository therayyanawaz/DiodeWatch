/* Shared formatting helpers. frontend/src/format.ts re-exports these, so the
   UTC handling below has one implementation. */
// Default to 0; call sites that need "not observed" print " -" instead.
export const fmt = (n, d = 0) => Number(n ?? 0).toLocaleString("en-US", {
  minimumFractionDigits: d, maximumFractionDigits: d
});
export const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
// Alert times are UTC. Rule alerts omit the zone and ML alerts use +00:00;
// without pinning the missing zone, JS reads one of them as local time.
export const fmtTime = (ts) => {
  const s = String(ts || "");
  const zoneless = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(s) &&
    !/(?:z|[+-]\d{2}:?\d{2})$/i.test(s);
  const d = new Date(zoneless ? `${s}Z` : s);
  if (s && !Number.isNaN(d.getTime()))
    return [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]
      .map((n) => String(n).padStart(2, "0")).join(":");
  const m = /T(\d{2}:\d{2}:\d{2})/.exec(s);   // non-ISO fallback: raw slice
  return m ? m[1] : s.slice(11, 19) || " -";
};
// Header clock in the viewer's timezone.
export const fmtLocal = (d = new Date()) =>
  [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((n) => String(n).padStart(2, "0")).join(":");

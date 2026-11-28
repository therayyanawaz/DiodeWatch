import { useEffect, useState } from "react";

// One toast per page. The id and .err class are styled by the shared sheet;
// role=status announces it without stealing focus.
export default function Toast({ message, isError }: { message: string; isError: boolean }) {
  const [shown, setShown] = useState(false);

  useEffect(() => {
    if (!message) return;
    setShown(true);
    const id = window.setTimeout(() => setShown(false), 4200);
    return () => window.clearTimeout(id);
  }, [message]);

  return (
    <div id="toast" className={isError ? "err" : undefined}
         role="status" aria-live="polite"
         style={{ opacity: shown ? 1 : 0 }}>
      {message}
    </div>
  );
}

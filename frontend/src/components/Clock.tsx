import { useEffect, useState } from "react";
import { fmtLocal } from "../format";

// Header clock is LOCAL; alert timestamps stay on the UTC evidence clock.
export default function Clock() {
  const [now, setNow] = useState(fmtLocal());

  useEffect(() => {
    const id = window.setInterval(() => setNow(fmtLocal()), 1000);
    return () => window.clearInterval(id);
  }, []);

  return (
    <span className="sys-clock" title="Local clock">
      <span>{now}</span><span> LOCAL</span>
    </span>
  );
}

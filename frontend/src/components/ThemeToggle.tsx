import { useEffect, useState } from "react";

// One theme key shared with the pre-paint script. The id stays because the
// stylesheet swaps the sun and moon glyphs by it.
export default function ThemeToggle() {
  const [dark, setDark] = useState(() => {
    try {
      return localStorage.getItem("sih-theme") === "dark";
    } catch {
      return false;
    }
  });

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "";
    try {
      localStorage.setItem("sih-theme", dark ? "dark" : "light");
    } catch {
      /* private mode: the choice does not persist */
    }
  }, [dark]);

  return (
    <button
      className="iconbtn"
      id="themeToggle"
      title="Toggle light / dark theme"
      aria-label="Toggle light / dark theme"
      onClick={() => setDark((v) => !v)}
    >
      <svg className="ic-sun" aria-hidden="true"><use href="#i-sun" /></svg>
      <svg className="ic-moon" aria-hidden="true"><use href="#i-moon" /></svg>
    </button>
  );
}

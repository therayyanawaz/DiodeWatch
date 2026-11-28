import { useEffect, useState } from "react";

// Canvas panels redraw when the theme attribute changes.
export function useThemeSignal(): "dark" | "light" {
  const read = () =>
    (document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  const [theme, setTheme] = useState<"dark" | "light">(read);

  useEffect(() => {
    const mo = new MutationObserver(() => setTheme(read()));
    mo.observe(document.documentElement, {
      attributes: true, attributeFilter: ["data-theme"],
    });
    return () => mo.disconnect();
  }, []);

  return theme;
}

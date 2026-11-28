import { useId } from "react";
import type { ReactNode } from "react";

// Wire the caveat as the button's description. A role="tooltip" node takes no
// name from its contents, so aria-describedby is what lets a screen reader
// announce it.
export default function Help({ about, edge = false, children }: {
  about: string;
  edge?: boolean;
  children: ReactNode;
}) {
  const tipId = useId();
  return (
    <button
      className={`help${edge ? " help--edge" : ""}`}
      type="button"
      aria-label={`About ${about}`}
      aria-describedby={tipId}
    >
      <svg aria-hidden="true"><use href="#i-help" /></svg>
      <span className="help-tip" role="tooltip" id={tipId}>{children}</span>
    </button>
  );
}

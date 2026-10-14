// Theme (brand-ui): Threatifier has ONE theme now, the dark brand theme. The light/dark toggle
// is gone; these helpers stay so existing callers keep working.

export type Theme = "light" | "dark";

export function getInitialTheme(): Theme {
  return "dark";
}

export function applyTheme(_theme: Theme): void {
  document.documentElement.classList.add("dark");
}

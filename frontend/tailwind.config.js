/** @type {import('tailwindcss').Config} */

// Threatifier brand theme (brand-ui branch). The app is DARK ONLY now (index.html sets class="dark").
//
// Instead of editing every page, the Tailwind colour families the pages already use are remapped
// to the brand here, so layouts and logic stay untouched:
//   slate   -> charcoal greys from #272727 (page #141414, panels #272727, borders #333,
//              text #E5E5E5, secondary text #A3A3A3)
//   indigo  -> brand red (primary buttons, links, focus rings)
//   red     -> brand reds at 500/600
//   amber, emerald, green, blue, sky, violet, purple, orange -> neutral or red tints, so amber
//              is left ONLY for the "medium" severity chip (explicit colour in badges.tsx).

const charcoal = {
  50: "#fafafa",
  100: "#f0f0f0",
  200: "#E5E5E5", // body text
  300: "#d4d4d4",
  400: "#b8b8b8",
  500: "#A3A3A3", // secondary text (5.9:1 on #272727)
  600: "#8f8f8f",
  700: "#3d3d3d", // input borders, hover backgrounds
  800: "#333333", // panel borders, inputs
  900: "#272727", // panels
  950: "#141414", // page background
};

const brandRed = {
  50: "#fdecec",
  100: "#fbd5d6",
  200: "#f8aeb1",
  300: "#ff8f95", // link / accent text on dark (6.0:1 on #272727)
  400: "#ff8a90", // links on dark: softer than the alert red so real alerts stand out (6:1)
  500: "#EF1D26", // bright red: primary, alerts, critical
  600: "#CD2026", // deep red: buttons (white text 5.4:1), high
  700: "#a8191f",
  800: "#7a1418",
  900: "#4a0f12",
  950: "#2a0a0c",
};

// Warnings and notes that used amber: a soft red tint keeps them noticeable but on-brand.
const warnTint = {
  50: "#fdeeee",
  100: "#fadada",
  200: "#f4b8ba",
  300: "#f5a9ad", // warning text on dark (7.4:1 on #272727)
  400: "#ef8389",
  500: "#e2575d",
  600: "#c2464c",
  700: "#9b383d",
  800: "#6b272a",
  900: "#3b1719",
  950: "#251012",
};

// Positive / info states (Safe, Listening, info chips): calm light greys, no green or blue.
const calm = {
  50: "#f7f7f7",
  100: "#ececec",
  200: "#dcdcdc",
  300: "#E5E5E5",
  400: "#d0d0d0",
  500: "#A3A3A3",
  600: "#8f8f8f",
  700: "#5a5a5a",
  800: "#3a3a3a",
  900: "#2e2e2e",
  950: "#222222",
};

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  // Dark mode is switched by the "dark" class on <html>; it is always on in the brand theme.
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        slate: charcoal,
        indigo: brandRed,
        red: { ...brandRed, 500: "#EF1D26", 600: "#CD2026" },
        amber: warnTint,
        emerald: calm,
        green: calm,
        blue: calm,
        sky: calm,
        violet: calm,
        purple: calm,
        orange: warnTint,
        brand: { red: "#EF1D26", deep: "#CD2026", charcoal: "#272727", gray: "#A3A3A3", light: "#E5E5E5", page: "#141414" },
        sev: { critical: "#EF1D26", high: "#CD2026", medium: "#F59E0B", low: "#A3A3A3" },
      },
      fontFamily: {
        sans: ["Poppins", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};

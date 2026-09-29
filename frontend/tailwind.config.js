/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  // Dark mode is switched by adding the "dark" class on <html> (see lib/theme.ts).
  darkMode: "class",
  theme: {
    extend: {},
  },
  plugins: [],
};

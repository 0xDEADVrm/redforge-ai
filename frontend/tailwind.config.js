/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#08080a", 900: "#0e0e11", 850: "#141418", 800: "#1a1a1f", 700: "#26262d", 600: "#34343d", 500: "#4b4b57" },
        forge: { 400: "#f87171", 500: "#ef4444", 600: "#dc2626", 700: "#b91c1c", 900: "#450a0a" },
      },
      fontFamily: { mono: ["JetBrains Mono", "ui-monospace", "Menlo", "monospace"] },
    },
  },
  plugins: [],
};

/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        base: {
          950: "#0a0e17",
          900: "#0f1523",
          850: "#151d2e",
          800: "#1b253a",
          700: "#26334d",
          600: "#354666",
        },
        accent: {
          cyan: "#7dd3fc",
          blue: "#6366f1",
          indigo: "#818cf8",
          teal: "#5eead4",
          mint: "#a5b4fc",
        },
        status: {
          safe: "#38bdf8",
          suspicious: "#fbbf24",
          critical: "#fb7185",
          info: "#94a3b8",
        },
      },
      fontFamily: {
        sans: ["Plus Jakarta Sans", "Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
      boxShadow: {
        glass: "0 12px 36px -10px rgba(2, 6, 23, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.04)",
        indigoGlow: "0 0 28px -8px rgba(99, 102, 241, 0.25)",
      },
    },
  },
  plugins: [],
};

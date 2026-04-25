/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        oculus: {
          bg: "#020617",
          panel: "#0f172a",
          line: "#1f2937",
          accent: "#34d399",
          accentSoft: "#6ee7b7",
          danger: "#f87171",
        },
      },
      elevation: {
        glow: "0 0 0 1px rgba(52, 211, 153, 0.22), 0 0 30px rgba(52, 211, 153, 0.15)",
      },
      fontFamily: {
        display: ["Space Grotesk", "ui-sans-serif", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      keyframes: {
        reveal: {
          "0%": { opacity: "0", transform: "translateY(10px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        slideIn: {
          "0%": { opacity: "0", transform: "translateX(12px)" },
          "100%": { opacity: "1", transform: "translateX(0)" },
        },
        fadeOut: {
          "0%": { opacity: "1" },
          "100%": { opacity: "0" },
        },
        pulseSlow: {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.6" },
        },
      },
      animation: {
        reveal: "reveal 0.5s ease-out both",
        "slide-in": "slideIn 0.3s ease-out both",
        "fade-out": "fadeOut 0.25s ease-in both",
        "pulse-slow": "pulseSlow 3s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};


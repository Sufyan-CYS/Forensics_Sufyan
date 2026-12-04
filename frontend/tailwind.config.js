/** @type {import('tailwindcss').Config} */
const mono = ['"Space Mono"', '"IBM Plex Sans Arabic"', "monospace"];
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: { extend: { fontFamily: { sans: mono, serif: mono, mono } } },
  plugins: [],
};

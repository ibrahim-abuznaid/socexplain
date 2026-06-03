/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        'soc-bg': 'rgb(var(--soc-bg) / <alpha-value>)',
        'soc-surface': 'rgb(var(--soc-surface) / <alpha-value>)',
        'soc-border': 'rgb(var(--soc-border) / <alpha-value>)',
        'soc-muted': 'rgb(var(--soc-muted) / <alpha-value>)',
        'soc-text': 'rgb(var(--soc-text) / <alpha-value>)',
        'soc-accent': 'rgb(var(--soc-accent) / <alpha-value>)',
        'soc-critical': 'rgb(var(--soc-critical) / <alpha-value>)',
        'soc-high': 'rgb(var(--soc-high) / <alpha-value>)',
        'soc-medium': 'rgb(var(--soc-medium) / <alpha-value>)',
        'soc-low': 'rgb(var(--soc-low) / <alpha-value>)',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
}

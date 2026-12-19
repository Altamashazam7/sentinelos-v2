/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: {
          950: '#05070c',
          900: '#0a101b',
          850: '#0e1624',
          800: '#131d2e',
          700: '#1d2b42',
        },
      },
      fontFamily: {
        mono: [
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'Monaco',
          'Consolas',
          'Liberation Mono',
          'monospace',
        ],
      },
      boxShadow: {
        hairline: 'inset 0 1px 0 rgba(255, 255, 255, 0.04)',
        'glow-emerald': '0 0 32px -10px rgba(52, 211, 153, 0.65)',
        'glow-amber': '0 0 32px -10px rgba(251, 191, 36, 0.55)',
        'glow-rose': '0 0 32px -10px rgba(251, 113, 133, 0.55)',
        'glow-sky': '0 0 32px -10px rgba(56, 189, 248, 0.55)',
      },
      keyframes: {
        'pulse-soft': {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.45' },
        },
      },
      animation: {
        'pulse-soft': 'pulse-soft 2s ease-in-out infinite',
      },
    },
  },
  plugins: [],
};

const js = require('@eslint/js');
const globals = require('globals');

module.exports = [
  {
    ignores: ['**/*.bundle.js', 'user_data/']
  },
  js.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 2020,
      globals: {
        ...globals.browser,
        ...globals.node
      },
      sourceType: 'commonjs'
    },
    rules: {
      // Core quality rules
      'eqeqeq': 'error',
      'no-var': 'error',
      'prefer-const': 'error',

      // Style (minimal)
      'indent': ['error', 2],
      'quotes': ['error', 'single'],
      'semi': ['error', 'always'],

      // Disable overly strict rules
      'no-magic-numbers': 'off',
      'no-await-in-loop': 'warn',
      'no-process-exit': 'off',
      'no-console': 'off'
    }
  }
];

import { defineConfig, configDefaults } from 'vitest/config';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const packageJson = JSON.parse(readFileSync(fileURLToPath(new URL('./package.json', import.meta.url)), 'utf-8'));

export default defineConfig({
  test: {
    exclude: [...configDefaults.exclude, 'src/**/*.workers.spec.ts'],
    coverage: {
      provider: 'v8',
    },
  },
  define: {
    __AUTH0_API_JS_PACKAGE_NAME__: JSON.stringify(packageJson.name),
    __AUTH0_API_JS_PACKAGE_VERSION__: JSON.stringify(packageJson.version),
  },
});

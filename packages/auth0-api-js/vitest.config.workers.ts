import { defineConfig } from 'vitest/config';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const packageJson = JSON.parse(readFileSync(fileURLToPath(new URL('./package.json', import.meta.url)), 'utf-8'));

export default defineConfig({
  test: {
    pool: '@cloudflare/vitest-pool-workers',
    poolOptions: {
      workers: {
        wrangler: { configPath: './wrangler.toml' },
      },
    },
    include: ['src/**/*.workers.spec.ts'],
  },
  define: {
    __AUTH0_API_JS_PACKAGE_NAME__: JSON.stringify(packageJson.name),
    __AUTH0_API_JS_PACKAGE_VERSION__: JSON.stringify(packageJson.version),
  },
});

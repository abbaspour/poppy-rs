// Runs the same suite inside workerd, the Cloudflare Workers runtime.
import { cloudflareTest } from '@cloudflare/vitest-plugin'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [
    cloudflareTest({
      miniflare: { compatibilityDate: '2026-11-01', compatibilityFlags: [] },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
})

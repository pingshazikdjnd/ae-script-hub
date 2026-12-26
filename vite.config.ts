import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { cloudflare } from '@cloudflare/vite-plugin';

export default defineConfig(({ mode }) => ({
  plugins: [
    react(),
    tailwindcss(),
    cloudflare({
      // Local `pnpm dev` stays 100% offline-friendly (local D1/R2 + local AI fallback).
      // Run `pnpm run dev:remote` after `wrangler login` to test live Cloudflare Workers AI.
      remoteBindings: mode === 'remote',
    }),
  ],
  worker: {
    format: 'es',
  },
}));

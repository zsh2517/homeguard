import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', 'GATEWAY_')
  const target = env.GATEWAY_CONTROL_URL || 'http://localhost:18447'
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api/': { target, changeOrigin: true },
        '/oidc/': { target, changeOrigin: true },
      },
    },
  }
})

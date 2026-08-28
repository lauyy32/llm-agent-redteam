import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// dev proxy：/api → 后端 FastAPI (localhost:8000)
export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})

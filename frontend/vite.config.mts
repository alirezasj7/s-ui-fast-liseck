// Plugins
import vue from '@vitejs/plugin-vue'
import vuetify, { transformAssetUrls } from 'vite-plugin-vuetify'

// Utilities
import { defineConfig } from 'vite'
import { fileURLToPath, URL } from 'node:url'

export default defineConfig({
  base: '',
  plugins: [
    {
      name: 'mdi-woff2',
      enforce: 'pre',
      transform(code, id) {
        // All browsers supported by this Vite build support WOFF2.
        if (!id.endsWith('/@mdi/font/css/materialdesignicons.css')) return
        const woff2 = code.match(/url\("[^"]+\.woff2[^"]*"\) format\("woff2"\)/)
        if (!woff2) throw new Error('Missing MDI WOFF2 source')
        return code.replace(/src:[^;]+;\s*src:[^;]+;/, 'src: ' + woff2[0] + ';')
      },
    },
    vue({
      template: { transformAssetUrls },
    }),
    vuetify({
      autoImport: true,
      styles: {
        configFile: 'src/styles/settings.scss',
      },
    })
  ],
  build: {
    manifest: false,
    outDir: 'dist',
  },
  define: { 'process.env': {} },
  optimizeDeps: {
    exclude: ['vue-i18n'],
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
    extensions: ['.js', '.json', '.jsx', '.mjs', '.ts', '.tsx', '.vue'],
  },
  server: {
    port: 3000,
    proxy: {
      '/app/api': {
        target: 'http://localhost:2095',
        changeOrigin: false,
      },
    },
  }
})

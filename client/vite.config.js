import react from '@vitejs/plugin-react';
import process from 'node:process';
import { defineConfig } from 'vite';

// Le navigateur parle à Vite en same-origin ; Vite relaie REST et WebSocket.
// Pour choisir un autre serveur, définir VITE_PROXY_TARGET (ex. http://localhost:4040).
const proxyTarget = process.env.VITE_PROXY_TARGET || 'http://localhost:4040';

// frame-ancestors est ignoré dans une balise <meta> : il est envoyé en en-tête HTTP par Caddy (caddy/common.caddy).
// CSP injectée uniquement au build (le dev server de Vite a besoin de scripts inline pour le HMR).
const cspPlugin = () => ({
  name: 'secureline-csp',
  apply: 'build',
  transformIndexHtml: () => [{
    tag: 'meta',
    attrs: {
      'http-equiv': 'Content-Security-Policy',
      content: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; form-action 'self'",
    },
    injectTo: 'head-prepend',
  }],
});

export default defineConfig({
  plugins: [react(), cspPlugin()],
  server: {
    proxy: {
      '/auth': { target: proxyTarget, changeOrigin: true },
      '/users': { target: proxyTarget, changeOrigin: true },
      '/messages': { target: proxyTarget, changeOrigin: true },
      '/ws': { target: proxyTarget, changeOrigin: true, ws: true },
    },
  },
});

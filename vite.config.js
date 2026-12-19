import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import trayServer from './server/trayServer.js';

export default defineConfig({
  plugins: [react(), trayServer()],
});

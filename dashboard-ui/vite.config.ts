import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../server/internal/webui/dist",
    emptyOutDir: false, // thư mục này có .gitignore để go:embed luôn biên dịch được; dev.py dọn assets cũ
    target: ["chrome125", "edge125", "firefox128", "safari17.5"], // có light-dark()
  },
});

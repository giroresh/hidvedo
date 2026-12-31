// SPDX-License-Identifier: MPL-2.0

import react from "@vitejs/plugin-react";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { defineConfig } from "vite";

// The Swagger page comes from its own package, unchanged. Together with the
// licences of everything that ends up in the page.
const extras = {
  name: "extras",
  closeBundle() {
    mkdirSync("dist/swagger", { recursive: true });
    for (const f of ["swagger-ui.css", "swagger-ui-bundle.js"]) copyFileSync(`node_modules/swagger-ui-dist/${f}`, `dist/swagger/${f}`);
    const list = ["react", "react-dom", "scheduler", "qrcode-generator", "swagger-ui-dist"].map((p) => {
      const j = JSON.parse(readFileSync(`node_modules/${p}/package.json`, "utf8"));
      let text = "";
      for (const f of ["LICENSE", "LICENSE.txt", "NOTICE"]) {
        try {
          text += readFileSync(`node_modules/${p}/${f}`, "utf8") + "\n";
        } catch {
          // not every package has all of them
        }
      }
      return `${p} ${j.version} (${j.license})\n\n${text || "See the package."}`;
    });
    writeFileSync("dist/licences.txt", list.join("\n" + "-".repeat(70) + "\n"));
    writeFileSync("dist/.gitkeep", "");
  },
};

export default defineConfig({
  plugins: [react(), extras],
  // Nothing inside the page as data:, so that the browser can refuse it.
  build: { assetsInlineLimit: 0, modulePreload: { polyfill: false } },
});

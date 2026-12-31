// SPDX-License-Identifier: MPL-2.0

import react from "@vitejs/plugin-react";
import { writeFileSync } from "node:fs";
import { defineConfig } from "vite";

// The page for one-time links. It is a build of its own, because the outside
// portal must not even contain the rest.
export default defineConfig({
  plugins: [react(), { name: "keep", closeBundle: () => writeFileSync("../internal/portal/page/.gitkeep", "") }],
  base: "/share/",
  publicDir: false,
  build: { outDir: "../internal/portal/page", emptyOutDir: true, assetsInlineLimit: 0, modulePreload: { polyfill: false }, rolldownOptions: { input: "share.html" } },
});

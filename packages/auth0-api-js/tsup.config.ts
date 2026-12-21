import { defineConfig } from "tsup";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";

const packageJson = JSON.parse(readFileSync(fileURLToPath(new URL("./package.json", import.meta.url)), "utf-8"));

export default defineConfig([
  {
    entry: [
      "src/index.ts",
    ],
    format: ["cjs", "esm"],
    dts: true,
    sourcemap: true,
    define: {
      __AUTH0_API_JS_PACKAGE_NAME__: JSON.stringify(packageJson.name),
      __AUTH0_API_JS_PACKAGE_VERSION__: JSON.stringify(packageJson.version),
    },
  },
]);

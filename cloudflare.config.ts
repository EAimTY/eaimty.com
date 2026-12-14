import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "eaimty_com",
    compatibilityDate: "2026-12-01",
    entrypoint: "./src/worker/index.ts",
    domains: ["eaimty.com"],
    workersDev: false,
    assets: {
      htmlHandling: "none",
      notFoundHandling: "none",
      runWorkerFirst: ["/*", "!/assets/*", "!/favicon.ico"],
    },
    env: {
      ASSETS: bindings.assets(),
      GITHUB_REPO: bindings.text("EAimTY/eaimty.com"),
      GITHUB_TOKEN: bindings.secret(),
      GITHUB_APP_CLIENT_ID: bindings.secret(),
      GITHUB_APP_CLIENT_SECRET: bindings.secret(),
      SESSION_SECRET: bindings.secret(),
      ACME_CHALLENGE_FILENAME: bindings.secret(),
      ACME_CHALLENGE_CONTENT: bindings.secret(),
    },
  },
});

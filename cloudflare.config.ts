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
      ACME_DIRECTORY_URL: bindings.text("https://acme-v02.api.letsencrypt.org/directory"),
      ACME_API_TOKEN: bindings.secret(),
      ACME_ACCOUNT_PRIVATE_KEY: bindings.secret(),
      CLOUDFLARE_ZONE_ID: bindings.secret(),
      CLOUDFLARE_DNS_API_TOKEN: bindings.secret(),
    },
  },
});

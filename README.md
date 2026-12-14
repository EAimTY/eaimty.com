# [eaimty.com](https://eaimty.com)

This repository is the source code for **[https://eaimty.com](https://eaimty.com)**, EAimTY's personal blog.

## Overview

`eaimty.com` is a lightweight personal blog running on a single Cloudflare Worker with Static Assets and no external database:

- **GitHub Issues as CMS** — Posts, yearly archives, and standalone pages live as GitHub Issues in this repository, cached at the edge and served with an RSS 2.0 feed (`/rss.xml`) and per-route SEO/OpenGraph metadata.
- **GitHub-Backed Comments** — Visitors sign in with GitHub to comment directly on each post's GitHub Issue, backed by encrypted `HttpOnly` session cookies.
- **ACME Certificate Issuance** — Includes an authenticated ACME v2 DNS-01 endpoint for automated TLS certificate issuance for `eaimty.com` via the Cloudflare DNS API.

## Tech Stack

- **Runtime & Backend**: Cloudflare Workers, Hono, TypeScript
- **Frontend**: SolidJS v2, Tailwind CSS v4, Vite

## ACME Certificate Issuance

`POST https://eaimty.com/api/acme` issues an ECDSA P-384 TLS certificate via ACME v2 DNS-01. Authenticate with `Authorization: Bearer <ACME_API_TOKEN>` and pass one or more repeated `domain` query parameters (restricted to `eaimty.com`, its subdomains, and single-level wildcards; comma-separated lists are rejected).

On success, the endpoint returns HTTP `200` (`Cache-Control: no-store`) with a JSON payload:

- `domains` — Normalized list of SAN domains included in the certificate.
- `certificate` — Full PEM certificate chain (leaf followed by intermediates), ending with a newline (`fullchain.pem`).
- `privateKey` — Freshly generated PKCS#8 PEM ECDSA P-384 private key, ending with a newline (`privkey.pem`).

Fetch a certificate and write the PEM files atomically with `curl` and `jq`:

```bash
# Request a certificate (repeat `domain` for multiple SANs)
resp="$(curl -fsS -X POST \
  -H "Authorization: Bearer ${ACME_API_TOKEN}" \
  "https://eaimty.com/api/acme?domain=eaimty.com&domain=*.eaimty.com")"

# Write fullchain.pem (0644) and privkey.pem (0600) atomically
printf '%s' "$resp" | jq -ej '.certificate' > fullchain.pem.tmp \
  && (umask 077 && rm -f privkey.pem.tmp && printf '%s' "$resp" | jq -ej '.privateKey' > privkey.pem.tmp) \
  && chmod 644 fullchain.pem.tmp \
  && mv fullchain.pem.tmp fullchain.pem \
  && mv privkey.pem.tmp privkey.pem

# Optional: verify the issued SANs and validity window
openssl x509 -in fullchain.pem -noout -ext subjectAltName -dates
```

After replacing `fullchain.pem` and `privkey.pem`, reload your TLS server to pick up the new certificate.

---

This project is developed entirely by AI agents; see [`AGENTS.md`](AGENTS.md) for engineering and architecture guidelines.

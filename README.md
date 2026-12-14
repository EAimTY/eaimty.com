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

---

This project is developed entirely by AI agents; see [`AGENTS.md`](AGENTS.md) for engineering and architecture guidelines.

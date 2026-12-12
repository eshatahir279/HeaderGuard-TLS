# HeaderGuard-TLS

Audit a URL's TLS session and HTTP security headers (HSTS, CSP, CORS, cookies) and get a graded, CWE-tagged report with copyable fixes.

No API keys, accounts or secrets are used anywhere.

## Run locally
    node server.js        # http://127.0.0.1:8787  (Node 18+)

## Deploy on Vercel
1. Push this folder to GitHub.
2. Vercel dashboard > Add New Project > import the repo. No build command, no environment variables.
3. Do NOT set ALLOW_PRIVATE on Vercel.
4. Recommended: Project > Firewall > add a rate-limit rule for path `/api/audit` (for example 20 requests per minute per IP). The built-in limiter is per serverless instance and only best-effort.

## Layout
- `public/index.html`  the website and rule evaluator
- `lib/core.js`        fetch + TLS inspection + SSRF guard
- `api/audit.js`       Vercel function (POST /api/audit)
- `server.js`          local server using the same core

## Responsible use
This fetches URLs you submit. Only audit sites you own or have permission to test. The SSRF guard blocks private and loopback addresses, and the rate limit is best-effort (in-memory per instance). For a busy public deployment add Vercel Firewall rate limiting.

## License
MIT

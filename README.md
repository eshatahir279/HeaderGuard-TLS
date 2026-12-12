<div align="center">

# HeaderGuard-TLS

**Read the handshake. Grade the headers.**

A zero-dependency security posture workbench that inspects a site's TLS session and HTTP response headers, then produces a graded, CWE-tagged report with copyable fixes.

[Features](#features) · [Quick start](#quick-start) · [Deploy](#deploy-to-vercel) · [API](#api) · [Rules](#rules-and-scoring) · [Security](#security-model) · [Limitations](#limitations)

</div>

<!-- Add a screenshot here:  ![HeaderGuard-TLS report](docs/screenshot.png) -->

---

## Features

- **Live audit.** Fetches the target URL server-side and reads the real response headers, including every `Set-Cookie`.
- **Real TLS inspection.** Reports the negotiated protocol version, cipher suite, certificate expiry and whether the certificate chain is trusted.
- **Graded report.** Letter grade (`A+` to `F`), a 0 to 100 posture score and counts by `CRITICAL`, `HIGH`, `MEDIUM` and `LOW` severity.
- **CWE-tagged findings.** Every finding carries a weakness ID (for example CWE-319, CWE-693, CWE-942) and a copyable fix snippet.
- **Paste mode.** Score headers you paste in, or use the built-in Hardened, Weak and Partial presets. This runs entirely in the browser.
- **Graceful fallback.** If `/api/audit` is unreachable, the page falls back to a deterministic client-side evaluator.
- **Zero dependencies.** Node.js built-ins only, so there is nothing to install and no supply-chain surface.
- **SSRF protected.** Private, loopback and link-local targets are blocked on every redirect hop.

## How it works

```
Browser  ──POST /api/audit {target}──▶  Node backend (lib/core.js)
   ▲                                      │  resolve DNS, reject private IPs
   │                                      │  pin connection to the checked IP
   │                                      │  GET target, follow ≤5 redirects
   │                                      │  read TLS version, cipher, certificate
   └──── {rawHeaders, tls, status} ◀──────┘
   │
   └─ evaluate(rawHeaders) in the page  →  grade, score, findings
```

The backend only collects evidence. Scoring lives in one place, the evaluator in `public/index.html`, so live and pasted audits are graded by identical rules.

## Quick start

Requires **Node.js 18 or newer**.

```bash
git clone https://github.com/YOUR-USERNAME/headerguard-tls.git
cd headerguard-tls
node server.js
```

Open <http://127.0.0.1:8787>.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | Port to listen on |
| `HOST` | `127.0.0.1` | Interface to bind to |
| `ALLOW_PRIVATE` | unset | Set to `1` to allow private and loopback targets. **Local testing only.** |

To audit a service on your own machine:

```bash
ALLOW_PRIVATE=1 node server.js        # macOS / Linux
$env:ALLOW_PRIVATE=1; node server.js  # Windows PowerShell
```

## Deploy to Vercel

1. Push this repository to GitHub.
2. In Vercel choose **Add New Project** and import the repository.
3. Leave the build command and environment variables empty, then deploy.
4. Do **not** set `ALLOW_PRIVATE`.
5. Recommended: add a Firewall rate-limit rule for `/api/audit` (for example 20 requests per minute per IP). The built-in limiter is in-memory per serverless instance and therefore best-effort.

`public/` is served statically and `api/audit.js` runs as a serverless function.

## API

### `POST /api/audit`

Request (`Content-Type: application/json`):

```json
{ "target": "https://example.com" }
```

Response `200`:

```json
{
  "target": "https://example.com",
  "finalUrl": "https://example.com/",
  "status": 200,
  "chain": [{ "url": "https://example.com/", "status": 200 }],
  "tls": {
    "version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "trusted": true,
    "authError": null,
    "certExpires": "Jan  1 00:00:00 2027 GMT",
    "certSubject": "example.com",
    "certIssuer": "Example CA"
  },
  "rawHeaders": "HTTP/1.1 200 OK\nX-TLS-Version: TLSv1.3\n..."
}
```

Errors return `{ "error": "message" }` with status `400` (bad input or blocked target), `405`, `413`, `415`, `429` (rate limited), `502`, `504` (timeout) or `508` (too many redirects).

```bash
curl -X POST http://127.0.0.1:8787/api/audit \
  -H "content-type: application/json" \
  -d '{"target":"https://example.com"}'
```

## Rules and scoring

| Area | Check | Severity | CWE |
|---|---|---|---|
| Transport | Served over plain HTTP | CRITICAL | 319 |
| Transport | TLS 1.0, TLS 1.1 or SSL negotiated | HIGH | 327 |
| Transport | Weak cipher (RC4, 3DES, NULL, EXPORT, MD5) | HIGH | 327 |
| Transport | Certificate not trusted | HIGH | 295 |
| HSTS | Header missing | HIGH | 319 |
| HSTS | `max-age` under six months | MEDIUM | 319 |
| HSTS | No `includeSubDomains` | LOW | 319 |
| CSP | Policy missing | HIGH | 693 |
| CSP | `unsafe-inline` or `unsafe-eval` | HIGH | 79 |
| CSP | Wildcard source | MEDIUM | 693 |
| CSP / XFO | No `frame-ancestors` or `X-Frame-Options` | MEDIUM | 1021 |
| CSP | No `object-src` | LOW | 693 |
| CORS | `*` origin together with credentials | CRITICAL | 942 |
| CORS | `null` origin allowed | HIGH | 942 |
| CORS | `*` origin | MEDIUM | 942 |
| Cookies | Missing `Secure`, or `SameSite=None` without it | HIGH | 614 |
| Cookies | Missing `HttpOnly` | MEDIUM | 1004 |
| Cookies | Missing `SameSite` | MEDIUM | 1275 |
| Hygiene | Missing `X-Content-Type-Options: nosniff` | LOW | 693 |
| Hygiene | Missing `Referrer-Policy` or `Permissions-Policy` | LOW | 200 / 693 |
| Hygiene | Version in `Server` or `X-Powered-By` | LOW | 200 |
| Hygiene | Legacy `X-XSS-Protection: 1`, missing charset | LOW | 644 |

**Score** starts at 100 and loses 25, 12, 6 or 2 points per `CRITICAL`, `HIGH`, `MEDIUM` or `LOW` finding.
**Grade:** `A+` 97 or more, `A` 90, `B` 80, `C` 70, `D` 55, otherwise `F`. Any `CRITICAL` finding caps the grade at `D`.

The weighting is this project's own scheme, not an industry standard, so grades are not comparable with other tools.

## Security model

This service makes outbound requests to user-supplied URLs, so it is hardened accordingly:

- DNS is resolved first and every address must be public. The socket is then pinned to the checked address, which prevents DNS-rebinding between check and connect.
- The same check runs on every redirect hop, with a maximum of 5.
- Only `http` and `https` are accepted, with no credentials in the URL and ports limited to 80, 443, 8080 and 8443.
- Responses are never read past the headers, so no remote body is downloaded.
- Limits: 8 second timeout, 8 KB request body, 30 audits per minute per IP.
- Requests must be `application/json`, which forces a CORS preflight and blocks cross-site form posts.
- Any `X-TLS-*` header sent by the target is discarded so a site cannot fake its own TLS result.
- The page is served with a strict Content Security Policy.

**Use responsibly.** Only audit sites you own or have permission to test.

## Limitations

- One GET to one URL. Other paths, authenticated pages and post-login cookies are not covered.
- TLS version is the one the server selects. A server that supports TLS 1.0 but prefers 1.3 reports as 1.3.
- CDNs and WAFs may serve a challenge page to the scanner, and that page's headers are what get graded.
- CSP analysis is rule-based and does not evaluate nonce or hash correctness or report-only policies.
- For authoritative results, cross-check with SSL Labs, Mozilla Observatory and securityheaders.com.

## Project structure

```
.
├── api/audit.js        Vercel serverless function
├── lib/core.js         fetch, TLS inspection, SSRF guard (shared)
├── public/index.html   website and rule evaluator
├── server.js           local server using the same core
├── vercel.json         function limits and security headers
└── package.json
```

## License

[MIT](LICENSE)git remote add origin https://github.com/eshatahir279/headergurad-tls.gitgit remote add origin https://github.com/eshatahir279/headergurad-tls.gitgit remote add origin https://github.com/eshatahir279/headergurad-tls.gitgit remote add origin https://github.com/eshatahir279/headergurad-tls.git

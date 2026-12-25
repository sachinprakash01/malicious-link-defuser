# Malicious Link Defuser

A practical link checker for everyday use. Paste a link and get a plain-English
second opinion — **Safe**, **Suspicious**, **Dangerous**, or **Not assessed** — with
the confidence, risk level, top reasons, and a safe-to-share defanged version of
the address.

> A second opinion, not a guarantee. See [Limitations](#limitations).

## Screenshots

Screenshots are not checked in yet. Add them to `docs/screenshots/` using the
names below; see [`docs/screenshots/README.md`](docs/screenshots/README.md) for
capture notes.

| Placeholder | What to show |
|---|---|
| `docs/screenshots/home-light.png` | Landing page in light mode with the "Check a link" card and sample links |
| `docs/screenshots/result-dangerous-dark.png` | Dark mode Dangerous result with verdict, confidence, risk, defanged URL, and "Why was this flagged?" |
| `docs/screenshots/result-redirect-dark.png` | A suspicious redirect wrapper with the "Where this link really goes" panel and destination assessment |
| `docs/screenshots/mobile-light-result.png` | Mobile-width light mode result with recent checks beneath |

## What's new for everyday users

- **One job, one screen**: a single input, a **Check link** button, and a clear
  loading state. No dashboard or raw feature tables.
- **Plain-English result card**: verdict colour plus icon, confidence in the
  verdict, risk level and threat score, and a short summary.
- **"Why was this flagged?"**: the fired safety rule and the top model signals
  translated into everyday language. Raw feature names are not shown in the UI.
- **Defanged URL with copy**: addresses are shown as `hxxps://example[.]com`
  so they cannot be clicked by accident. Results never contain live clickable
  links, including Dangerous results.
- **Short-link look-ahead**: known shorteners and trusted redirectors are
  inspected safely, without following redirects automatically or opening the
  final page.
- **Try it immediately**: four sample links (Safe, Suspicious, Dangerous, and a
  local address that is left unrated).
- **Recent checks**: the last six checks in the current browser tab only,
  stored in `sessionStorage` and cleared when the tab closes.
- **Light and dark mode**: follows the system preference first, remembers a
  manual choice in `localStorage`.
- **Accessible and responsive**: labelled controls, visible focus styles,
  live status announcements, reduced-motion support, colour plus icon/text for
  every verdict, and layouts tested from 390 px mobile width upward.
- **Trust content on the page**: how it works, honest limitations, and a
  privacy note.

## Quick start

Requires **Python 3.12.10** (matching `.python-version`).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python src/app.py
```

On macOS/Linux activate with `source .venv/bin/activate`. Then open
`http://127.0.0.1:5000`. Set `PORT` to use a different port.

The v3 model artifacts are already in `models/`. The app loads
`models/rf_v3.joblib`, `models/v3_features.joblib`, and
`models/shap_explainer_v3.joblib` at startup and does not fall back to an older
model.

## How it works

1. **Input validation and normalisation** (`src/url_validation.py`): trim
   surrounding whitespace and invisible edge characters, add `https://` when
   the scheme is missing, accept `http`/`https` only, and require a credible
   domain name or numeric host.
2. **Existing classifier and rule layer** (`src/app.py`,
   `src/extract_features.py`): a Random Forest model scores the address using
   16 lexical features and per-URL SHAP values, then the existing safety rules
   check private/obfuscated/public IP addresses, brand impersonation, the
   authority allowlist, user-hosted content, and URL shorteners.
3. **Safe redirect look-ahead** (`src/redirects.py`): for known shorteners and
   trusted redirectors only, inspect redirect information without following it
   or fetching the final page. If a destination is revealed it is analysed
   locally by the same model and rules.
4. **Presentation** (`src/presentation.py`): map raw output to a stable public
   payload with friendly verdict labels, confidence, risk level, rule/signal
   explanations, and advice. Caution escalates, never downgrades: a short link
   stays Suspicious even if its destination looks safe, while a suspicious or
   dangerous destination becomes the main verdict.
5. **UI** (`src/templates/index.html`, `src/static/styles.css`,
   `src/static/app.js`): renders the result, manages loading/error states,
   copies defanged addresses, toggles the theme, and keeps session-only recent
   checks.

The model, feature extraction, training code, and score thresholds are
unchanged. Trust-list and brand-name rules were revised; see
[CHANGES.md](CHANGES.md).

## Input validation and normalisation

| Input | Behaviour |
|---|---|
| `  Example.com/Path  ` | Trimmed; `https://example.com/Path` |
| `example.com` | Scheme added: `https://example.com/` |
| `//example.com/a` | Becomes `https://example.com/a` |
| `HTTP://EXAMPLE.COM:8080/a` | Scheme and host lowercased; port/path preserved |
| `javascript:alert(1)`, `data:`, `ftp:`, `mailto:`, `file:` | Rejected as `UNSUPPORTED_SCHEME` |
| Empty or invisible-only input | Rejected as `EMPTY_URL` |
| `hello`, `localhost`, `https://example..com`, `https://example.com:99999` | Rejected as `INVALID_URL` with a friendly message |
| Spaces, tabs, newlines or control characters inside the link | Rejected as `INVALID_URL` |
| More than 2,048 characters | Rejected as `URL_TOO_LONG` |
| Private, local, or obfuscated numeric hosts | Allowed through so existing rules can classify them; private/local addresses are reported as **Not assessed** |

Unicode hostnames are accepted when they convert to a valid IDNA domain.
Paths, queries, and fragments are preserved to avoid changing how the model
scores a link.

## Short links and redirects

`src/redirects.py` follows a deliberately narrow safety model:

- It contacts **only** known URL shorteners (from `SHORTENERS` in
  `src/extract_features.py`) or trusted redirector hosts (the authority
  allowlist). Arbitrary hosts are never contacted.
- For trusted redirect wrappers such as `google.com/url?q=...`, the embedded
  target is read from common redirect query parameters (`url`, `u`, `q`,
  `redirect`, `redirect_uri`, `next`, `continue`, `dest`, `target`, `goto`,
  `return`) with **no network request** to the wrapper.
- Shorteners are asked for redirect headers only: `HEAD` with
  `allow_redirects=False`, with a streamed, body-less, non-following `GET`
  fallback when a shortener rejects `HEAD` or answers without a `Location`
  header. Responses are closed immediately; page bodies are never read.
- Limits: at most 3 redirect hops, 1.5 s per request, 3.5 s total. Redirect
  loops, missing locations, unexpected schemes, and private/reserved targets are
  handled without requesting the final host.
- If a destination is revealed, the final URL is analysed locally by the
  existing classifier. The final page is never requested.
- If expansion fails or is refused, the original verdict stands and the UI
  explains that the destination could not be confirmed. Short links stay
  Suspicious.

## API

### `POST /api/check`

Use this endpoint for new integrations. Send an 8 KB-max JSON object with a
`url` string.

```bash
curl -X POST http://127.0.0.1:5000/api/check \
  -H "Content-Type: application/json" \
  -d '{"url": "example.com"}'
```

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/check `
  -ContentType "application/json" -Body '{"url":"example.com"}'
```

Success (`200 OK`):

```json
{
  "ok": true,
  "data": {
    "input_url": "https://example.com/",
    "checked_url": "https://example.com/",
    "defanged_url": "hxxps://example[.]com/",
    "original_defanged_url": "hxxps://example[.]com/",
    "was_expanded": false,
    "verdict": {
      "key": "safe",
      "label": "Safe",
      "summary": "Nothing in the link's structure strongly resembles a known phishing pattern."
    },
    "confidence": { "score": 93.8, "unit": "percent" },
    "risk": {
      "score": 6.2,
      "level": { "key": "low", "label": "Low" },
      "raw_ml_score": 6.2
    },
    "why": {
      "rule": {
        "fired": false,
        "name": "No special rule matched",
        "explanation": "The machine-learning model made this call from the overall structure of the link."
      },
      "signals": [
        {
          "title": "Short, simple website name",
          "detail": "The website name is only 11 characters long, leaving less room to imitate a real brand."
        }
      ]
    },
    "advice": "No red flags stood out, but this is not a guarantee. Check that the address matches who sent it before you enter personal details.",
    "destination": {
      "attempted": false,
      "status": "not_needed",
      "final_url": null,
      "final_defanged_url": null,
      "hops": [],
      "message": null,
      "assessment": null,
      "is_primary": false
    },
    "analysis": { "...": "raw classifier result, same shape as legacy /check" },
    "original_analysis": null
  },
  "meta": {
    "request_id": "4c1028b0c0ec",
    "model": "rf_v3.joblib",
    "version": "2.0.0"
  }
}
```

Field notes:

| Field | Meaning |
|---|---|
| `verdict.key` | `safe`, `suspicious`, `dangerous`, or `unknown` (private/local address not rated) |
| `verdict.label` | `Safe`, `Suspicious`, `Dangerous`, or `Not assessed` |
| `confidence` | Certainty in the verdict, 50–99.9, capped below 100. `null` when not assessed |
| `risk.score` | Threat score 0–100 after rule overrides; `null` when not assessed |
| `risk.level` | `low` (<25), `moderate` (<50), `high` (<75), `critical` (≥75), or `unknown` |
| `risk.raw_ml_score` | Model score before rule overrides |
| `why.rule` | Name and plain-English explanation of the fired rule, or that no rule matched |
| `why.signals` | Up to four plain-English contributing signals; no raw feature keys |
| `destination` | Redirect look-ahead context. `status` is `not_needed`, `expanded`, `not_expanded`, or `failed` |
| `destination.assessment` | When expanded, a full public assessment of the destination, even if the original link remains the main verdict |
| `checked_url` / `defanged_url` | The address the main verdict is about; when caution escalates to a dangerous/suspicious destination, these point at the destination |
| `analysis` / `original_analysis` | Raw classifier output for programmatic use; `original_analysis` is populated when the main verdict came from an expanded destination |

A short link that expands to a destination with no strong warning signs keeps
its original **Suspicious** verdict and shows the destination's assessment
alongside it. A short link that expands to a Suspicious or Dangerous destination
escalates so the destination becomes the main result.

Errors use one envelope:

```json
{
  "ok": false,
  "error": {
    "code": "INVALID_URL",
    "message": "That doesn't look like a complete web address. Include a domain like example.com."
  },
  "meta": {
    "request_id": "9f2c1a7b4e01",
    "model": "rf_v3.joblib",
    "version": "2.0.0"
  }
}
```

| HTTP | `error.code` | When |
|---:|---|---|
| 400 | `INVALID_REQUEST` | Body is not a JSON object (for example, invalid JSON or a form post) |
| 400 | `EMPTY_URL` | `url` is blank after trimming |
| 400 | `INVALID_URL` | `url` is missing or not text, contains spaces/control characters, or is not a credible web address |
| 400 | `URL_TOO_LONG` | Trimmed link or normalised link exceeds 2,048 characters |
| 400 | `UNSUPPORTED_SCHEME` | Scheme is not `http` or `https` |
| 413 | `PAYLOAD_TOO_LARGE` | Request body exceeds 8 KB |
| 429 | `RATE_LIMITED` | Rate limit hit; includes a `Retry-After` header |
| 404 | `NOT_FOUND` | Unknown `/api/*` route |
| 405 | `METHOD_NOT_ALLOWED` | Wrong HTTP method on an `/api/*` route |
| 500 | `ANALYSIS_FAILED` | Unexpected server error; internals are logged only as an error type and request ID |

### `GET /health`

Exempt from rate limiting. Returns `200` when the model, feature list, and SHAP
explainer are loaded, otherwise `503` with `"status": "degraded"`.

```json
{ "status": "ok", "model_loaded": true, "model": "rf_v3.joblib", "version": "2.0.0" }
```

### `POST /check` (legacy)

The original raw-result endpoint is kept for existing clients. It uses the same
normalisation and safe redirect look-ahead, returns the raw analysis object
(not the friendly envelope), and keeps its original error shapes:
`400 {"error": "Invalid request"}`, `413 {"error": "Request body too large"}`,
and `500 {"error": "Analysis failed"}`. New work should use `/api/check`.

### Rate limits

- `POST /api/check`: 20 per minute per client IP (`API_CHECK_RATE_LIMIT`)
- `POST /check`: 30 per minute per client IP (`LEGACY_CHECK_RATE_LIMIT`)
- Global default for other routes: 120 per minute
- `GET /health` is exempt

Storage is in-memory (`memory://`), so limits are per process and reset on
restart — appropriate for the single Render instance. Configure limits as
Flask-Limiter strings if needed.

## Privacy and logging

- Each check writes one structured INFO log line containing `request_id`,
  route, method, HTTP status, outcome, a 12-character SHA-256 hash of the
  normalised URL (`url_id`), hostname, verdict, rule name, error code, and
  duration. **Full URLs, paths, queries, fragments, and raw exception text are
  not logged.**
- Redirect look-ahead errors deliberately drop exception text so a URL from a
  failed request cannot leak into logs. Unexpected API failures log only the
  request ID, URL hash, and exception type.
- The link is used only to score the current request. Recent checks are a
  client-side convenience stored in `sessionStorage`; they disappear when the
  browser tab closes and are never sent to the server as a history.
- Checking can involve a DNS lookup of the host (existing classifier
  behaviour) and, for known shorteners/trusted redirectors only, a header-only
  HTTP request to the redirector. The final page is never fetched.
- No accounts, ads, or analytics scripts. Rate limiting keeps the client IP in
  server memory only.
- The page loads its fonts from Google Fonts. That request goes to Google's font
  servers and does not include the link you type. Self-host the fonts if you
  need to avoid third-party requests entirely.

## Limitations

- No detector is 100% accurate. **Do not rely only on this tool.** "Safe" means
  no strong warning signs were found in the address; it does not certify the
  site, its owner, or what happens after you click.
- The checker reads the address and its structure, not the page content. A
  hacked legitimate site, or a scam hosted on a big platform, can still look
  ordinary.
- If a shortener blocks lookup, answers without a destination, or times out,
  the destination is not confirmed and the short link stays Suspicious.
- The model learned from historical phishing examples, so new or very
  short-lived scams may be missed. Redirect look-ahead can take a moment if a
  shortener is slow to answer; it is capped at 3.5 seconds.
- Private and local network addresses are reported as **Not assessed** and are
  not given a confidence or risk score.
- If a message pressures you to act urgently, asks for a password or payment,
  or offers something too good to be true, verify it another way: open the
  organisation's official app or type its address yourself.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `5000` | Port for `python src/app.py` |
| `LOG_LEVEL` | `INFO` | Application log level |
| `API_CHECK_RATE_LIMIT` | `20 per minute` | Rate limit for `POST /api/check` |
| `LEGACY_CHECK_RATE_LIMIT` | `30 per minute` | Rate limit for legacy `POST /check` |

The request body limit is fixed at 8 KB (`MAX_CONTENT_LENGTH`).

## Deploy to Render

- **Environment**: Python 3.12.10
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `gunicorn src.app:app`
- **Required artifacts** (checked in): `models/rf_v3.joblib`,
  `models/v3_features.joblib`, `models/shap_explainer_v3.joblib`
- **Metadata**: `models/model_meta.json` is checked in and pins Python 3.12.10
  and the library versions. If it does not match the runtime, the app refuses
  to start, so run it on Python 3.12.10 (`.python-version`). Regenerate it with
  `python src/model_meta.py` after any retrain.

The app is designed for the Render free tier: no new dependencies beyond the
existing pinned requirements, in-memory rate limiting, and hard timeouts on
redirect look-ahead. The free instance is a single process, so in-memory rate
limits are not shared across multiple instances or preserved across restarts.

## Project structure

```
data/dataset_v3.csv              <- v3 training data (git-ignored)
models/                          <- v3 model, features, SHAP explainer, optional metadata
figures/                         <- evaluation figures
results.json                     <- earlier experiment results (see caveats)
src/app.py                       <- Flask app, routes, existing classifier/rule layer
src/url_validation.py            <- input validation, normalisation, defanging
src/presentation.py              <- verdict/confidence/risk copy and plain-English explanations
src/redirects.py                 <- safe short-link and redirector look-ahead
src/extract_features.py          <- 16-feature lexical extractor (unchanged)
src/model_meta.py                <- artifact version/hash metadata writer and verifier
src/train_v3.py                  <- v3 training script (unchanged)
src/predict.py                   <- CLI prediction script
src/templates/index.html         <- link-checker page
src/static/styles.css            <- design system, light/dark themes, responsive layout
src/static/app.js                <- client-side validation, result rendering, recent checks, theme
tests/                           <- pytest suite
docs/screenshots/                <- screenshot placeholders and capture notes
Procfile                         <- Render start command
requirements.txt                 <- pinned dependencies from the Python 3.12 venv
```

Legacy training helpers (`src/train.py`, `src/build_dataset.py`,
`src/diagnose_bias.py`) remain in place for reference.

## Tests

From the repository root, with the virtual environment active:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests
```

Pass `tests` explicitly so pytest collects only this project's suite. New tests
cover validation and defanging, plain-English presentation (including no raw
feature names), safe redirect expansion with mocked HTTP, API envelopes and
error codes, rate limiting, privacy-safe logging, UI wiring, and backward
compatibility with the legacy `/check` endpoint and rule tests.

## Model and training (unchanged)

The served v3 model is trained on `data/dataset_v3.csv` (git-ignored, so the
training data is not in the repository): Tranco legitimate URLs plus OpenPhish
and PhishTank phishing URLs. The evaluation below was produced by
`src/train_v3.py` and covers 6,285 URLs (4,774 train / 1,511 test) with 16
lexical features.

> **Caveats on these numbers.** The "time-based" split orders phishing URLs by
> `collected_at`. Records from one OpenPhish or Tranco snapshot share a single
> timestamp, so the split is less time-based than its name suggests. The
> legitimate test domains are chosen at random. The results file produced by
> that run, `results_v3.json`, is not in this repository. `results.json` is
> from an earlier experiment on a different public dataset (88,647 URLs). Its
> "refined" model (96.63% accuracy) is not the model served here, so do not
> read that figure as this app's performance.

The metric tables that used to appear here came from `results_v3.json`, which is
not in this repository, so they cannot be reproduced from it. Treat any figures
quoted for this model as unverified until the results file and training data
are added back.

Retrain with `python src/train_v3.py`, then write artifact metadata with
`python src/model_meta.py`. The training scripts and artifacts were not modified
for the link-checker update.

### CLI demo

From `src`:

```bash
cd src
python predict.py "http://some-suspicious-url.com/login?verify=1"
```

Prints a verdict, a risk score, and the top features driving that decision.

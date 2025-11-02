# redir.py — Minimal Open Redirect Finder

A tiny, fast Python scanner that finds **server-side open redirects** on a target website you own (or have permission to test). It **only reports actionable hits**—cases where replacing/adding a query parameter causes the browser (or the server) to redirect to your **webhook host** (final host equals your webhook host with HTTP 200, or a 3xx `Location` header points to your webhook host).

## What it does

1. **Same-host crawl** from your start URL:

   * Extracts links from `<a href>`, `<form action>`, inline absolute URLs, and root-relative paths.
   * Seeds a small set of **common endpoints** (`/login`, `/callback`, `/redirect`, etc.) to catch thin/SPA pages.

2. **Builds param tests** for each discovered same-host link:

   * **Embedded**: If a param value already contains a URL (plain/encoded), replace just that substring.
   * **Force**: Force-set any **present** parameter to your webhook in several **payload variants**.
   * **Guess**: If the link already has a query string, add/replace **redirect-ish** param names
     (e.g., `url`, `redirect`, `next`, `return`, `callback`, …).

3. **Tries payload variants in order** and **stops per-param on first success**.

4. **Global early-stop** (default): The scan stops as soon as it finds **any** working redirect; then it runs a **Confirming** pass to try **all payload variants** on that **same (link,param,mode)** and lists which ones actually work.

## What it does NOT do

* Does **not** execute or evaluate **client-side** redirects (JS `window.location`, meta-refresh, etc.)—it focuses on server-side behavior observed via HTTP.
* Does **not** bypass login or handle auth flows; scan what the unauthenticated user can reach (or run it against a session-aware proxy if you extend it).
* Does **not** brute-force forms or submit POST bodies by default (links only).
* Does **not** report generic redirects to the same site; only **webhook-verified** redirects out.

---

## Install

Requires Python 3.9+.

```bash
python -m venv venv
source venv/bin/activate           # Windows: venv\Scripts\activate
pip install -U pip
pip install requests beautifulsoup4 tqdm urllib3
```

(If you prefer a file, use:)

```text
# requirements.txt
requests
beautifulsoup4
tqdm
urllib3
```

Then:

```bash
pip install -r requirements.txt
```

---

## Quick Start

Pick a **webhook URL** you control (e.g., `https://webhook.site/<UUID>`), then run:

```bash
python redir.py https://target.example https://webhook.site/<UUID> \
  -d 1 -p 200 -c 12 -o findings.json
```

* `-d/--depth` — crawl depth (default `1`)
* `-p/--max-pages` — max pages to crawl (default `200`)
* `-c/--workers` — concurrency for testing (default `12`)
* `-o/--out` — output JSON file (default `findings.json`)

You’ll see two progress bars: **Crawling** → **Testing** and then a final summary:

```
[done] saved N findings to findings.json
```

### Localhost / self-signed

For local testing with a self-signed cert or HTTP targets:

```bash
python redir.py http://127.0.0.1:5000 https://webhook.site/<UUID> \
  -d 1 -p 50 -c 8 -o findings.json --debug
```

`--debug` disables TLS verification for convenience (quietly).

---

## Output Format

`findings.json` contains an array of objects like:

```json
{
  "page_url": "https://target.example/page",
  "original_link": "https://target.example/go?url=/landing",
  "param": "url",
  "mode": "force",
  "payload_variant": "//webhook.site",
  "replaced_piece": "",
  "tested_url": "https://target.example/go?url=%2F%2Fwebhook.site",
  "final_url": "https://webhook.site/...",
  "status_code": 200
}
```

* **mode**:

  * `embedded`: replaced only an embedded URL substring within the param value
  * `force`: replaced the whole param value
  * `guess-add` / `guess-replace`: added or replaced a redirect-like parameter

---

## Usage examples

Scan shallowly (only start page), stop on first hit, then confirm all variants:

```bash
python redir.py https://target.example https://webhook.site/<UUID> \
  -d 0 -p 1 -c 1 -o findings.json
```

Scan a little deeper with more pages:

```bash
python redir.py https://target.example https://webhook.site/<UUID> \
  -d 2 -p 400 -c 16 -o findings.json
```

Scan **everything** without early-stop (enumerate many params/links):

```bash
python redir.py https://target.example https://webhook.site/<UUID> \
  -d 2 -p 400 -c 16 -o findings.json --no-stop-on-first
```

---

## How it decides a “hit”

A test counts as a **finding** if **either**:

1. The final resolved URL’s **host** equals your **webhook host** **and** the final status is `200`.
2. The response is a **3xx** and its `Location` header points to your **webhook host**.

This gives you **out-of-the-box** exploitable redirects you can replay.

---

## Performance & Signal Tuning

* **Reduce test volume:** the list `REDIRECT_PARAM_NAMES` is intentionally trimmed to common names. You can add more if you need coverage, or keep it lean for speed.
* **Limit payload shapes:** `build_payload_variants()` tries a handful of high-signal shapes in a smart order to hit fast and stop early. You can add/remove variants.
* **Guessing policy:** the scanner only guesses redirect-like names on links that **already have a query string**—that keeps the total tests reasonable.

---

## Limitations

* **No JS or meta-refresh evaluation.** This tool is for **server-side** redirect behavior via HTTP.
* **No login flows**: if an endpoint is behind auth, you’ll need to extend the tool to carry cookies or run via a proxy session.
* **False negatives** can happen if a site requires nontrivial headers/tokens or blocks automated traffic.

---

## Ethics & Safety

* **Only test with permission.** Unauthorized scanning is illegal and unethical.
* Be mindful of **traffic volume**—although this tool aims to be lean, it still sends multiple requests per link/param.
* Prefer a **staging** environment when possible.

---

## Troubleshooting

* **“It found nothing”** on a page that clearly has `/go?url=...`:

  * Ensure your **start URL host** and link host are the **same** (scope is same-host only).
  * Try `-d 0 -p 1` to focus on the start page only.
  * Use a simple webhook host (e.g., `webhook.site`), and verify with `curl -i` that the vulnerable endpoint returns a `302` to your webhook URL.

* **TLS warnings/noise**:

  * Use `--debug` for localhost/self-signed tests (quietly disables TLS verify).

* **Huge test counts / slow**:

  * Lower `-d` and `-p`.
  * Keep `REDIRECT_PARAM_NAMES` short.
  * Keep `build_payload_variants()` compact.

---

## Dev Notes

The code is heavily commented and split into logical sections:

* **Crawler** → **Task builder** → **Worker** (with early-stop) → **Confirm pass** → **Write JSON**.

The default early-stop mode is tailored for **“find a single, replayable PoC fast”** workflows. If you prefer enumeration, pass `--no-stop-on-first`.

---

## Legal

For educational and authorized security testing. You are responsible for complying with local laws and your contracts.


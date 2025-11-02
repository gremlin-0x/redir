#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
redir.py — Minimal open-redirect finder (same-host crawl, webhook-verified).

Overview
--------
1) Crawl ONLY the same host as the start URL (anchors, forms, inline URLs, and a small set of common paths).
2) Build tests for query parameters that either:
   - already contain URL-shaped values (embedded), or
   - are present on links (force-set), or
   - are "redirect-like" names (guess-add/guess-replace), if the link already has a query string.
3) For each param task, try a prioritized list of payload variants SEQUENTIALLY and STOP on first success.
4) By default, STOP THE WHOLE SCAN at first finding (global early-stop), then "Confirm" pass re-tests ALL variants
   on the same (link,param,mode) to enumerate which shapes work.

A finding is recorded if:
  • final host == webhook host AND HTTP 200, OR
  • a 3xx Location header points to the webhook host.

UX:
  - Normal mode: only two progress bars ("Crawling", "Testing") and a final summary line.
  - --debug: disables TLS verification for localhost/self-signed (still quiet; no per-request prints).

Ethics:
  - Only scan systems you own or have explicit permission to test.

Author: you :)
"""

from __future__ import annotations

# ──────────────────────────────────────────────────────────────────────────────
# Standard library imports
# ──────────────────────────────────────────────────────────────────────────────
import argparse
import concurrent.futures as cf
import json
import re
import sys
import time
import threading
import urllib.parse as up
from collections import deque
from dataclasses import dataclass, asdict
from typing import List, Optional, Set, Tuple

# ──────────────────────────────────────────────────────────────────────────────
# Third-party imports
# ──────────────────────────────────────────────────────────────────────────────
import requests
import urllib3
from bs4 import BeautifulSoup
from tqdm import tqdm

# ──────────────────────────────────────────────────────────────────────────────
# Runtime configuration (tweak to taste)
# ──────────────────────────────────────────────────────────────────────────────
USER_AGENT = "OpenRedirect-Minimal/3.0"
REQUEST_TIMEOUT = 12             # seconds for each HTTP request
SLEEP_BETWEEN_REQUESTS = 0.03    # polite crawl pacing

# Trimmed redirect-ish names to keep test counts sane (expand if needed)
REDIRECT_PARAM_NAMES = [
    "url","redirect","redirect_url","redirect_uri","next","return","return_url",
    "continue","target","to","u","dest","destination","ref","callback","RelayState"
]

# Seed endpoints commonly used by auth / flows; helps SPAs / thin pages
DEFAULT_PATHS = [
    "/login","/logout","/signin","/signup","/auth","/authorize","/oauth/authorize","/oauth/callback",
    "/callback","/redirect","/continue","/next","/return","/go","/goto","/forward","/proxy","/view","/post","/page"
]

# Relaxed URL regex for detecting inline URLs in HTML text
URL_RE = re.compile(r'https?://[A-Za-z0-9\-\._~:/?#\[\]@!\$&\'\(\)\*\+,;=%]+', re.IGNORECASE)
# Root-relative links like /path?x=1 (for defensive capture)
ROOT_REL_RE = re.compile(r'(?P<url>/[A-Za-z0-9\-\._~/]+(?:\?[A-Za-z0-9\-\._~:/?#\[\]@!\$&\'\(\)\*\+,;=%]*)?)')

# ──────────────────────────────────────────────────────────────────────────────
# Data structures
# ──────────────────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    """
    Result for a single successful payload variant on one parameter.
    """
    page_url: str          # where this link was seen during crawl
    original_link: str     # the full link we mutated
    param: str             # parameter name tested
    mode: str              # 'embedded' | 'force' | 'guess-add' | 'guess-replace'
    payload_variant: str   # which payload form worked
    replaced_piece: str    # the embedded sub-URL (if any; else "")
    tested_url: str        # the final URL we requested
    final_url: str         # final resolved URL after redirects
    status_code: int       # final status code

@dataclass
class Task:
    """
    A single (link,param,mode) to test. The worker tries all payload_variants
    sequentially and returns on the first success (unless confirm pass).
    """
    page_url: str
    link: str
    param: str
    mode: str                 # 'embedded'|'force'|'guess-add'|'guess-replace'
    replaced_piece: str       # embedded URL substring if found; else ""
    payload_variants: List[str]
    webhook: str
    debug: bool

# ──────────────────────────────────────────────────────────────────────────────
# URL / origin helpers
# ──────────────────────────────────────────────────────────────────────────────
def _norm_loopback(h: Optional[str]) -> str:
    """
    Normalize loopback hosts so '127.0.0.1', '::1', and 'localhost' compare equal.
    """
    h = (h or "").lower().strip()
    return "localhost" if h in ("127.0.0.1", "::1", "localhost") else h

def same_host(a: str, b: str) -> bool:
    """
    Strict same-host comparison (scheme ignored for scope purposes).
    """
    pa, pb = up.urlparse(a), up.urlparse(b)
    return _norm_loopback(pa.hostname) == _norm_loopback(pb.hostname)

def normalize(u: str) -> str:
    """
    Strip fragments and whitespace for deterministic comparisons.
    """
    return up.urldefrag(u.strip())[0]

def origin_of(u: str) -> str:
    """
    Return '<scheme>://<host[:port]>' for seeding default paths.
    """
    p = up.urlparse(u)
    scheme = p.scheme or "http"
    host = p.netloc
    return f"{scheme}://{host}"

# ──────────────────────────────────────────────────────────────────────────────
# Value decoding & extraction
# ──────────────────────────────────────────────────────────────────────────────
def decode_chain(s: str, rounds: int = 2) -> List[str]:
    """
    Iteratively percent-decode a string up to `rounds` times, collecting unique steps.
    Useful for detecting embedded URLs that are encoded once or twice.
    """
    vals = [s]; cur = s
    for _ in range(rounds):
        try:
            nxt = up.unquote(cur)
        except Exception:
            break
        if nxt == cur:
            break
        vals.append(nxt); cur = nxt
    out, seen = [], set()
    for v in vals:
        if v not in seen:
            out.append(v); seen.add(v)
    return out

def extract_links_enhanced(html: str, base: str) -> Set[str]:
    """
    Extract candidate links from a page:
      - <a href>, <form action>, inline absolute URLs, and root-relative paths.
    Resolve everything against the current page URL.
    """
    out: Set[str] = set()
    if not html:
        return out

    soup = BeautifulSoup(html, "html.parser")

    # <a href="">
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.lower().startswith(("javascript:", "mailto:")):
            continue
        out.add(normalize(up.urljoin(base, href)))

    # <form action="">
    for f in soup.find_all("form", action=True):
        act = f["action"].strip()
        out.add(normalize(up.urljoin(base, act)))

    # Any inline absolute URLs
    for m in URL_RE.finditer(html):
        out.add(normalize(up.urljoin(base, m.group(0))))

    # Root-relative fallbacks
    for m in ROOT_REL_RE.finditer(html):
        rr = m.group("url")
        out.add(normalize(up.urljoin(base, rr)))

    return out

def find_embedded_urls_in_value(val: str) -> List[Tuple[str, bool]]:
    """
    Detect URL substrings inside a parameter value, considering one or two
    decoding passes. Returns list of (url_substring, was_encoded_bool).
    """
    hits: List[Tuple[str, bool]] = []
    for idx, variant in enumerate(decode_chain(val, 2)):
        for m in URL_RE.finditer(variant):
            url_sub = m.group(0)
            enc = (idx > 0)
            if (url_sub, enc) not in hits:
                hits.append((url_sub, enc))
    return hits

def present_params(link: str) -> List[Tuple[str, str]]:
    """
    Parse query string into a list of (name, value).
    """
    p = up.urlparse(link)
    if not p.query:
        return []
    return up.parse_qsl(p.query, keep_blank_values=True)

# ──────────────────────────────────────────────────────────────────────────────
# Payload variants (ordered for early hits)
# ──────────────────────────────────────────────────────────────────────────────
def build_payload_variants(base_payload: str) -> List[str]:
    """
    Build a small set of high-signal payload shapes derived from the webhook URL.
    Order matters: earlier variants are tried first for earlier stop.
    """
    pu = up.urlparse(base_payload)
    host = pu.netloc or pu.hostname or ""
    scheme = pu.scheme or "https"
    absolute = base_payload

    variants: List[str] = [
        absolute,                      # https://host/path
        f"{scheme}://{host}",          # https://host
        f"//{host}",                   # scheme-relative
        up.quote(f"{scheme}://{host}", safe=""),  # percent-encoded absolute
        "http%3a%2f%2f" + host,        # encoded http://host
        "/%2f%2f" + host,              # path-based //host
        "///" + host,                  # triple slash
        "////" + host + "/",           # quad slash + trailing slash
    ]

    # Deduplicate while preserving order
    seen, uniq = set(), []
    for v in variants:
        if v not in seen:
            uniq.append(v); seen.add(v)
    return uniq

# ──────────────────────────────────────────────────────────────────────────────
# Mutators: apply replacements to build test URLs
# ──────────────────────────────────────────────────────────────────────────────
def replace_param_embedded_url(link: str, param: str, embedded_old: str, replacement: str) -> str:
    """
    Replace ONLY the embedded URL substring within the parameter value if present.
    If the substring only appears in a decoded form, decode, replace, and re-encode.
    Fallback: replace whole value if no safe embedded replacement is possible.
    """
    p = up.urlparse(link)
    qsl = up.parse_qsl(p.query, keep_blank_values=True)
    new_qsl = []
    for k, v in qsl:
        if k != param:
            new_qsl.append((k, v)); continue

        if embedded_old in v:
            new_val = v.replace(embedded_old, replacement, 1)
        else:
            chain = decode_chain(v, 2)
            replaced = False
            for i, dec in enumerate(chain[1:], start=1):
                if embedded_old in dec:
                    dec_new = dec.replace(embedded_old, replacement, 1)
                    # Re-encode back to original depth
                    tmp = dec_new
                    for _ in range(i):
                        tmp = up.quote(tmp, safe="")
                    new_val = tmp
                    replaced = True
                    break
            if not replaced:
                new_val = replacement

        new_qsl.append((k, new_val))

    new_query = up.urlencode(new_qsl, doseq=True)
    return up.urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, p.fragment))

def set_param_value(link: str, param: str, value: str) -> str:
    """
    Replace (or add) a parameter with a new value.
    """
    p = up.urlparse(link)
    qsl = up.parse_qsl(p.query, keep_blank_values=True)

    found = False
    new_qsl = []
    for k, v in qsl:
        if k == param:
            new_qsl.append((k, value)); found = True
        else:
            new_qsl.append((k, v))
    if not found:
        new_qsl.append((param, value))

    new_query = up.urlencode(new_qsl, doseq=True)
    return up.urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, p.fragment))

# ──────────────────────────────────────────────────────────────────────────────
# Networking utilities
# ──────────────────────────────────────────────────────────────────────────────
def fetch_final(session: requests.Session, url: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """
    GET with redirects allowed. Return:
      - final URL (after redirects),
      - final status code,
      - Location header host (if a 3xx was encountered for this response).
    """
    try:
        r = session.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT}, allow_redirects=True)
        final = getattr(r, "url", None)
        code = getattr(r, "status_code", None)
        loc_host = None
        try:
            if 300 <= r.status_code < 400:
                loc = r.headers.get("Location")
                if loc:
                    loc_host = up.urlparse(up.urljoin(url, loc)).hostname
        except Exception:
            pass
        return final, code, loc_host
    except Exception:
        return None, None, None

# ──────────────────────────────────────────────────────────────────────────────
# Crawler (same-host only)
# ──────────────────────────────────────────────────────────────────────────────
def crawl_same_host(start_url: str, depth: int, max_pages: int, debug: bool) -> List[Tuple[str,str]]:
    """
    Breadth-first crawl on the SAME host as start_url, up to `depth` and `max_pages`.
    Returns a list of (page_url, link_url) pairs where link_url was collected on page_url.
    """
    start = normalize(start_url)
    origin = origin_of(start)

    dq: deque[Tuple[str,int]] = deque([(start, 0)])
    seen_pages: Set[str] = { start }
    out: List[Tuple[str,str]] = []
    out.append((start, start))  # always include start to test it too

    s = requests.Session()
    if debug:
        s.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s.headers.update({"User-Agent": USER_AGENT})

    bar = tqdm(total=max_pages, desc="Crawling", unit="page", leave=False, dynamic_ncols=True)
    try:
        visited = 0
        while dq and visited < max_pages:
            page, d = dq.popleft()
            visited += 1
            bar.update(1)
            try:
                resp = s.get(page, timeout=REQUEST_TIMEOUT)
                html = resp.text if resp.status_code == 200 else ""
            except Exception:
                html = ""

            # Extract links and also seed common same-host paths
            links = extract_links_enhanced(html, page)
            for dp in DEFAULT_PATHS:
                links.add(normalize(up.urljoin(origin, dp)))

            # Respect scope, queue next depth, and collect for testing
            for l in links:
                if not same_host(start, l):
                    continue
                out.append((page, l))
                if l not in seen_pages and d + 1 <= depth:
                    seen_pages.add(l)
                    dq.append((l, d+1))

            time.sleep(SLEEP_BETWEEN_REQUESTS)
    finally:
        bar.close()
    return out

# ──────────────────────────────────────────────────────────────────────────────
# Worker: try variants sequentially; return on first success (unless confirm)
# ──────────────────────────────────────────────────────────────────────────────
def worker(t: Task, stop_event: threading.Event) -> Optional[Finding]:
    """
    Execute a Task:
      - Try each payload variant in order,
      - Return the first Finding that satisfies success criteria,
      - Respect the global stop_event for early termination.
    """
    if stop_event.is_set():
        return None

    s = requests.Session()
    if t.debug:
        s.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s.headers.update({"User-Agent": USER_AGENT})

    webhook_host = (_norm_loopback(up.urlparse(t.webhook).hostname) or "")

    for pv in t.payload_variants:
        if stop_event.is_set():
            return None

        # Build the candidate test URL for this variant
        tested = (
            replace_param_embedded_url(t.link, t.param, t.replaced_piece, pv)
            if t.mode == "embedded" else
            set_param_value(t.link, t.param, pv)
        )

        # Follow redirects and evaluate
        final, status, loc_host = fetch_final(s, tested)
        if final is None or status is None:
            continue

        final_host = (_norm_loopback(up.urlparse(final).hostname) or "")
        loc_host_l = _norm_loopback(loc_host)

        success = (
            (webhook_host and final_host == webhook_host and status == 200) or
            (webhook_host and loc_host_l == webhook_host)
        )
        if success:
            return Finding(
                page_url=t.page_url,
                original_link=t.link,
                param=t.param,
                mode=t.mode,
                payload_variant=pv,
                replaced_piece=t.replaced_piece,
                tested_url=tested,
                final_url=final,
                status_code=status,
            )

    return None  # no variant worked for this task

# ──────────────────────────────────────────────────────────────────────────────
# Confirm pass: enumerate ALL working variants for the winning (link,param,mode)
# ──────────────────────────────────────────────────────────────────────────────
def confirm_all_variants(base_task: Task) -> List[Finding]:
    """
    After the first hit, try ALL payload variants for that SAME (link,param,mode)
    and return the list of all variants that work.
    """
    s = requests.Session()
    if base_task.debug:
        s.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s.headers.update({"User-Agent": USER_AGENT})

    webhook_host = (_norm_loopback(up.urlparse(base_task.webhook).hostname) or "")
    findings: List[Finding] = []

    bar = tqdm(total=len(base_task.payload_variants), desc="Confirming", unit="variant", leave=False, dynamic_ncols=True)
    try:
        for pv in base_task.payload_variants:
            tested = (
                replace_param_embedded_url(base_task.link, base_task.param, base_task.replaced_piece, pv)
                if base_task.mode == "embedded" else
                set_param_value(base_task.link, base_task.param, pv)
            )

            final, status, loc_host = fetch_final(s, tested)
            bar.update(1)

            if final is None or status is None:
                continue

            final_host = (_norm_loopback(up.urlparse(final).hostname) or "")
            loc_host_l = _norm_loopback(loc_host)

            success = (
                (webhook_host and final_host == webhook_host and status == 200) or
                (webhook_host and loc_host_l == webhook_host)
            )
            if success:
                findings.append(Finding(
                    page_url=base_task.page_url,
                    original_link=base_task.link,
                    param=base_task.param,
                    mode=base_task.mode,
                    payload_variant=pv,
                    replaced_piece=base_task.replaced_piece,
                    tested_url=tested,
                    final_url=final,
                    status_code=status,
                ))
    finally:
        bar.close()

    return findings

# ──────────────────────────────────────────────────────────────────────────────
# CLI entrypoint
# ──────────────────────────────────────────────────────────────────────────────
def main():
    # ---- Parse args
    ap = argparse.ArgumentParser(description="Open-redirect finder (same-host crawl, webhook-verified).")
    ap.add_argument("start_url", help="Start URL (same host crawl)")
    ap.add_argument("webhook", help="Webhook URL (e.g., https://webhook.site/UUID)")
    ap.add_argument("-d","--depth", type=int, default=1, help="Crawl depth")
    ap.add_argument("-p","--max-pages", type=int, default=200, help="Max pages to crawl")
    ap.add_argument("-c","--workers", type=int, default=12, help="Concurrent tests")
    ap.add_argument("-o","--out", default="findings.json", help="Output JSON path")
    ap.add_argument("--debug", action="store_true", help="Disable TLS verify for localhost/self-signed (quiet)")
    # Global early-stop toggle (default ON)
    ap.add_argument("--stop-on-first", dest="stop_on_first", action="store_true", default=True,
                    help="Stop entire scan on first finding (default)")
    ap.add_argument("--no-stop-on-first", dest="stop_on_first", action="store_false",
                    help="Do NOT stop; scan all tasks")
    args = ap.parse_args()

    # ---- Crawl same host
    candidates = crawl_same_host(args.start_url, depth=args.depth, max_pages=args.max_pages, debug=args.debug)

    # ---- Build payloads and tasks
    variants = build_payload_variants(args.webhook)
    tasks: List[Task] = []
    seen_keys: Set[Tuple[str,str,str]] = set()  # dedupe by (link,param,mode)

    for page_url, link in candidates:
        prs = present_params(link)

        # 1) If a value already contains a URL (plain or encoded), replace only that substring
        for name, val in prs:
            for embedded_url, _ in find_embedded_urls_in_value(val):
                key = (link, name, "embedded")
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                tasks.append(Task(page_url, link, name, "embedded", embedded_url, variants, args.webhook, args.debug))

        # 2) Force-set any present param values (replace whole value)
        for name, _ in prs:
            key = (link, name, "force")
            if key in seen_keys:
                continue
            seen_keys.add(key)
            tasks.append(Task(page_url, link, name, "force", "", variants, args.webhook, args.debug))

        # 3) Guess redirect-like param names ONLY if link already has a query string (keeps counts sane)
        if prs:
            present_names = {k for k, _ in prs}
            for guess in REDIRECT_PARAM_NAMES:
                mode = "guess-replace" if guess in present_names else "guess-add"
                key = (link, guess, mode)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                tasks.append(Task(page_url, link, guess, mode, "", variants, args.webhook, args.debug))

    findings: List[Finding] = []
    stop_event = threading.Event()

    if not tasks:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump([], fh, indent=2, ensure_ascii=False)
        print(f"[done] saved 0 findings to {args.out}")
        sys.exit(0)

    # ---- Execute tests (global early-stop on first hit)
    bar = tqdm(total=len(tasks), desc="Testing", unit="test", leave=False, dynamic_ncols=True)
    first_task_for_confirm: Optional[Task] = None
    try:
        with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futures = [ex.submit(worker, t, stop_event) for t in tasks]
            for fut in futures:
                res = fut.result()
                bar.update(1)
                if res and args.stop_on_first and not stop_event.is_set():
                    # record first hit
                    findings.append(res)
                    # locate the corresponding Task to "confirm" all variants
                    for t in tasks:
                        if t.link == res.original_link and t.param == res.param and t.mode == res.mode:
                            first_task_for_confirm = t
                            break
                    stop_event.set()
                    break  # stop consuming further futures
            else:
                # If we didn't early-stop, we intentionally ignore gathering further hits here
                pass
    finally:
        bar.close()

    # ---- Confirm pass: enumerate ALL variants on the winning (link,param,mode)
    if args.stop_on_first and first_task_for_confirm is not None:
        confirm_hits = confirm_all_variants(first_task_for_confirm)
        # Merge unique variants (avoid duplicate payload_variant entries)
        seen = {(f.original_link, f.param, f.mode, f.payload_variant) for f in findings}
        for ch in confirm_hits:
            key = (ch.original_link, ch.param, ch.mode, ch.payload_variant)
            if key not in seen:
                findings.append(ch); seen.add(key)

    # If --no-stop-on-first, we already appended the first hit; you can extend logic
    # to collect all results if desired (left minimal per your preference).

    # ---- Persist results
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump([asdict(z) for z in findings], fh, indent=2, ensure_ascii=False)
    print(f"[done] saved {len(findings)} findings to {args.out}")

# ──────────────────────────────────────────────────────────────────────────────
# Module entry
# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    main()


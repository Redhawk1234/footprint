#!/usr/bin/env python3
"""footprint: username and email footprint scanner."""
import argparse
import asyncio
import csv
import hashlib
import html
import json
import os
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import aiohttp
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress
from rich.table import Table

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
CACHE = Path(__file__).with_name("wmn-data.json")
HEADERS = {"User-Agent": "Mozilla/5.0 (footprint-osint/1.0)"}
SENSITIVE = {"xx NSFW xx", "dating"}
BANNER = "[bold red]FOOTPRINT[/]  [dim]username + email OSINT scanner[/]"
console = Console()


async def load_sites(session, refresh=False):
    if refresh or not CACHE.exists() or time.time() - CACHE.stat().st_mtime > 7 * 86400:
        async with session.get(WMN_URL) as r:
            r.raise_for_status()
            CACHE.write_bytes(await r.read())
    return json.loads(CACHE.read_text(encoding="utf-8"))["sites"]


async def check_site(session, limit, site, username):
    """Return a hit dict, None for no account, or 'error'."""
    name = username
    for ch in site.get("strip_bad_char", ""):
        name = name.replace(ch, "")
    name = quote(name, safe="")
    url = site["uri_check"].replace("{account}", name)
    body = site.get("post_body", "").replace("{account}", name) or None
    try:
        async with limit:
            async with session.request("POST" if body else "GET", url, data=body,
                                       headers=site.get("headers"),
                                       allow_redirects=False) as r:
                text = await r.text(errors="ignore")
                status = r.status
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        return "error"
    if status == site["e_code"] and site["e_string"] in text:
        return {"site": site["name"], "category": site["cat"],
                "url": site.get("uri_pretty", site["uri_check"]).replace("{account}", name)}
    if status == site["m_code"] and site.get("m_string", "") in text:
        return None
    return "error"


async def scan_username(session, sites, username, concurrency):
    limit = asyncio.Semaphore(concurrency)
    hits, errors = [], 0
    with Progress(console=console, transient=True) as bar:
        task = bar.add_task(f"Scanning {len(sites)} sites", total=len(sites))
        jobs = [check_site(session, limit, s, username) for s in sites]
        for job in asyncio.as_completed(jobs):
            result = await job
            bar.advance(task)
            if result == "error":
                errors += 1
            elif result:
                hits.append(result)
                bar.console.print(f"  [green]+[/] {result['site']}: {result['url']}")
    return sorted(hits, key=lambda h: (h["category"], h["site"].lower())), errors


async def scan_email(session, email):
    email = email.strip().lower()
    digest = hashlib.sha256(email.encode()).hexdigest()
    hits, notes = [], []
    try:
        async with session.get(f"https://api.gravatar.com/v3/profiles/{digest}") as r:
            if r.status == 200:
                p = await r.json()
                hits.append({"site": "Gravatar", "category": "email", "url": p["profile_url"]})
                for a in p.get("verified_accounts", []):
                    hits.append({"site": a["service_label"], "category": "linked on Gravatar",
                                 "url": a["url"]})
            elif r.status == 404:
                notes.append("Gravatar: no public profile")
            else:
                notes.append(f"Gravatar: could not check ({r.status})")
    except (aiohttp.ClientError, asyncio.TimeoutError):
        notes.append("Gravatar: could not check")

    key = os.getenv("HIBP_API_KEY")
    if not key:
        notes.append("Breaches: skipped (set HIBP_API_KEY or check haveibeenpwned.com)")
        return hits, notes
    try:
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}"
        async with session.get(url, headers={"hibp-api-key": key}) as r:
            if r.status == 200:
                for b in await r.json():
                    hits.append({"site": b["Name"], "category": "data breach",
                                 "url": "https://haveibeenpwned.com"})
            elif r.status == 404:
                notes.append("Breaches: none found")
            else:
                notes.append(f"Breaches: could not check ({r.status})")
    except (aiohttp.ClientError, asyncio.TimeoutError):
        notes.append("Breaches: could not check")
    return hits, notes


def save(hits, target, fmt):
    Path("reports").mkdir(exist_ok=True)
    safe = "".join(c if c.isalnum() else "_" for c in target)
    path = Path("reports") / f"{safe}_{datetime.now():%Y%m%d_%H%M%S}.{fmt}"
    fields = ["site", "category", "url"]
    if fmt == "json":
        path.write_text(json.dumps(hits, indent=2), encoding="utf-8")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fields)
            w.writeheader()
            w.writerows(hits)
    else:
        e = html.escape
        rows = "".join(
            f"<tr><td>{e(h['site'])}</td><td>{e(h['category'])}</td>"
            f"<td><a href='{e(h['url'])}' rel='noreferrer'>{e(h['url'])}</a></td></tr>"
            for h in hits)
        path.write_text(f"""<!doctype html><meta charset="utf-8"><title>Footprint report</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:sans-serif;padding:2rem}}
h1{{color:#ff4d4d}}input{{padding:.6rem;width:100%;box-sizing:border-box}}
table{{width:100%;border-collapse:collapse;margin-top:1rem}}
td,th{{padding:.5rem;border-bottom:1px solid #30363d;text-align:left;word-break:break-all}}
a{{color:#58a6ff}}</style>
<h1>FOOTPRINT</h1><p>{e(target)} · {len(hits)} results · {datetime.now():%Y-%m-%d %H:%M}</p>
<input placeholder="Filter results" oninput="for(const r of document.querySelectorAll('tbody tr'))
r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())">
<table><thead><tr><th>Site</th><th>Category</th><th>Link</th></tr></thead><tbody>{rows}</tbody></table>""",
                        encoding="utf-8")
    console.print(f"Saved [cyan]{path}[/]")


async def run(args):
    console.print(Panel(BANNER, expand=False))
    timeout = aiohttp.ClientTimeout(total=args.timeout)
    async with aiohttp.ClientSession(headers=HEADERS, timeout=timeout) as session:
        hits = []
        if args.username:
            sites = [s for s in await load_sites(session, args.refresh)
                     if s.get("valid", True) and (args.sensitive or s["cat"] not in SENSITIVE)
                     and (not args.category or s["cat"] == args.category)]
            found, errors = await scan_username(session, sites, args.username, args.concurrency)
            hits += found
            console.print(f"{len(found)} found, {errors} inconclusive, {len(sites)} checked")
        if args.email:
            found, notes = await scan_email(session, args.email)
            hits += found
            for note in notes:
                console.print(f"[yellow]{note}[/]")

    table = Table(title="Results")
    for col in ("Site", "Category", "Link"):
        table.add_column(col, overflow="fold")
    for h in hits:
        table.add_row(h["site"], h["category"], h["url"])
    console.print(table)
    target = " ".join(filter(None, [args.username, args.email]))
    for fmt in ("html", "csv", "json"):
        if getattr(args, fmt):
            save(hits, target, fmt)


def main():
    p = argparse.ArgumentParser(description="Audit a public digital footprint.")
    p.add_argument("-u", "--username")
    p.add_argument("-e", "--email")
    p.add_argument("--category", help="one category, e.g. coding, social, gaming")
    p.add_argument("--sensitive", action="store_true", help="include dating and adult sites")
    p.add_argument("--refresh", action="store_true", help="re-download the site list")
    p.add_argument("--concurrency", type=int, default=30)
    p.add_argument("--timeout", type=int, default=15)
    for fmt in ("html", "csv", "json"):
        p.add_argument(f"--{fmt}", action="store_true", help=f"save a {fmt.upper()} report")
    args = p.parse_args()
    if not (args.username or args.email):
        p.error("give --username and/or --email")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

"""
Dataset Builder v3 for Malicious Link Defuser
Collects balanced legitimate and phishing URLs using our own feature extractor:
- Legit: Tranco top 20k domains (bare homepage + up to 5 internal links with paths/queries).
- Phishing: OpenPhish public feed + PhishTank verified online feed.
- Saves raw snapshots to data/raw/ and final dataset to data/dataset_v3.csv.
"""
import os
import sys
import csv
import io
import time
import zipfile
import argparse
import datetime
import glob
import warnings
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

warnings.filterwarnings("ignore")

import requests
from bs4 import BeautifulSoup
import pandas as pd

# Add src to path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
sys.path.insert(0, BASE_DIR)

from extract_features import extract_features

RAW_DIR = os.path.join(PROJECT_ROOT, "data", "raw")
DEFAULT_OUTPUT = os.path.join(PROJECT_ROOT, "data", "dataset_v3.csv")

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 (MaliciousLinkDefuserResearch/3.0)"


def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def download_tranco_domains(limit: int = 20000) -> list:
    """Downloads top domains from Tranco list and saves a raw snapshot, or loads recent raw snapshot."""
    ensure_dir(RAW_DIR)
    
    # Check for existing snapshot
    cached_files = sorted(glob.glob(os.path.join(RAW_DIR, "tranco_top*.csv")), reverse=True)
    if cached_files:
        cached_path = cached_files[0]
        print(f"[*] Found existing Tranco snapshot: {cached_path}")
        domains = []
        with open(cached_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "," in line:
                    domains.append(line.split(",")[1].strip().lower())
        if len(domains) >= 1000:
            print(f"[+] Loaded {len(domains[:limit])} Tranco domains from local snapshot")
            return domains[:limit]

    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    snapshot_path = os.path.join(RAW_DIR, f"tranco_top{limit}_{timestamp}.csv")
    domains = []

    print(f"[*] Downloading Tranco top-{limit} domain list...")
    headers = {"User-Agent": USER_AGENT}

    # Attempt 1: Fetch via Tranco API for latest list ID
    try:
        api_resp = requests.get("https://tranco-list.eu/api/lists/date/latest", headers=headers, timeout=10)
        if api_resp.status_code == 200:
            list_id = api_resp.json().get("list_id")
            if list_id:
                url = f"https://tranco-list.eu/download/{list_id}/{limit}"
                resp = requests.get(url, headers=headers, timeout=30)
                if resp.status_code == 200 and len(resp.text) > 1000:
                    with open(snapshot_path, "w", encoding="utf-8") as f:
                        f.write(resp.text)
                    for line in resp.text.splitlines():
                        if "," in line:
                            domains.append(line.split(",")[1].strip().lower())
                    print(f"[+] Downloaded {len(domains)} Tranco domains via list ID {list_id}")
                    return domains[:limit]
    except Exception as e:
        print(f"[-] Tranco API download failed: {e}")

    # Attempt 2: Download top-1m.csv.zip
    try:
        zip_url = "https://tranco-list.eu/top-1m.csv.zip"
        print(f"[*] Fallback: downloading {zip_url}...")
        resp = requests.get(zip_url, headers=headers, timeout=60)
        with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
            for filename in z.namelist():
                if filename.endswith(".csv"):
                    with z.open(filename) as f:
                        content = f.read().decode("utf-8", errors="ignore")
                        with open(snapshot_path, "w", encoding="utf-8") as out_f:
                            out_f.write(content[:limit * 60])
                        for line in content.splitlines()[:limit]:
                            if "," in line:
                                domains.append(line.split(",")[1].strip().lower())
                        print(f"[+] Extracted {len(domains)} Tranco domains from zip")
                        return domains[:limit]
    except Exception as e:
        print(f"[-] Tranco zip fallback failed: {e}")

    # Fallback 3: Curated authoritative seed domains if network is unreachable
    if not domains:
        print("[!] Network unavailable, using top seed domains")
        domains = [
            "google.com", "youtube.com", "facebook.com", "microsoft.com", "apple.com",
            "amazon.com", "wikipedia.org", "cloudflare.com", "github.com", "linkedin.com",
            "twitter.com", "instagram.com", "netflix.com", "spotify.com", "stackoverflow.com",
            "nytimes.com", "bbc.com", "cnn.com", "reddit.com", "yahoo.com"
        ]
    return domains[:limit]


def crawl_domain_links(domain: str, max_internal_links: int = 5, timeout: int = 5) -> list:
    """
    Fetches the homepage for a domain and collects:
    - The bare homepage URL
    - Up to `max_internal_links` absolute internal links with real paths/query parameters.
    """
    domain = domain.strip().lower()
    bare_url = f"https://{domain}/"
    collected = [bare_url]
    headers = {"User-Agent": USER_AGENT}

    for scheme in ("https", "http"):
        try:
            target = f"{scheme}://{domain}"
            resp = requests.get(target, headers=headers, timeout=timeout, allow_redirects=True)
            if resp.status_code != 200:
                continue

            soup = BeautifulSoup(resp.content[:150000], "html.parser")
            found_paths = set()

            for a in soup.find_all("a", href=True):
                href = a["href"].strip()
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue

                full_url = urljoin(resp.url, href)
                parsed = urlparse(full_url)
                host = (parsed.hostname or "").lower()

                # Check internal host
                if host == domain or host.endswith("." + domain):
                    # Ensure it has a real path or query parameter
                    path = parsed.path or ""
                    query = parsed.query or ""
                    if (path and path != "/") or query:
                        norm = full_url.split("#")[0]
                        if norm not in found_paths and norm != bare_url:
                            found_paths.add(norm)
                            collected.append(norm)
                            if len(collected) >= (1 + max_internal_links):
                                break

            # If succeeded on https, don't retry http
            break
        except Exception:
            continue

    return collected


def collect_legit_urls(domains: list, target_count: int = 50000, max_workers: int = 50, timeout: int = 5) -> list:
    """Crawls Tranco domains in parallel to collect ~target_count legitimate URLs with paths."""
    print(f"[*] Crawling legit URLs from {len(domains)} Tranco domains (target: {target_count})...")
    legit_records = []
    seen = set()
    collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    executor = ThreadPoolExecutor(max_workers=max_workers)
    try:
        batch_size = max_workers * 4
        for i in range(0, len(domains), batch_size):
            if len(legit_records) >= target_count:
                break
            batch = domains[i:i + batch_size]
            futures = [executor.submit(crawl_domain_links, d, 5, timeout) for d in batch]
            for future in as_completed(futures):
                try:
                    urls = future.result()
                    for u in urls:
                        if u not in seen:
                            seen.add(u)
                            legit_records.append({
                                "url": u,
                                "label": 0,
                                "source": "tranco",
                                "collected_at": collected_at
                            })
                            if len(legit_records) >= target_count:
                                break
                except Exception:
                    pass
                if len(legit_records) >= target_count:
                    break
            print(f"    -> Progress: {len(legit_records)} / {target_count} legit URLs collected")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    print(f"[+] Completed crawling: {len(legit_records)} legit URLs collected")
    return legit_records


def download_openphish_feed() -> list:
    """Downloads OpenPhish public feed and saves a timestamped raw snapshot."""
    ensure_dir(RAW_DIR)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    snapshot_path = os.path.join(RAW_DIR, f"openphish_{timestamp}.txt")
    records = []

    print("[*] Downloading OpenPhish public feed (https://openphish.com/feed.txt)...")
    headers = {"User-Agent": USER_AGENT}
    try:
        resp = requests.get("https://openphish.com/feed.txt", headers=headers, timeout=15)
        if resp.status_code == 200:
            with open(snapshot_path, "w", encoding="utf-8") as f:
                f.write(resp.text)
            collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            lines = [l.strip() for l in resp.text.splitlines() if l.strip()]
            for u in set(lines):
                records.append({
                    "url": u,
                    "label": 1,
                    "source": "openphish",
                    "collected_at": collected_at
                })
            print(f"[+] OpenPhish: snapshot saved to {snapshot_path} ({len(records)} unique URLs)")
        else:
            print(f"[-] OpenPhish returned status {resp.status_code}")
    except Exception as e:
        print(f"[-] OpenPhish download failed: {e}")

    return records


def download_phishtank_feed(max_count: int = 30000) -> list:
    """Downloads PhishTank verified online feed to ensure an ample, timestamped phishing set."""
    ensure_dir(RAW_DIR)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    snapshot_path = os.path.join(RAW_DIR, f"phishtank_{timestamp}.csv")
    records = []

    print("[*] Downloading PhishTank online-valid feed (https://data.phishtank.com/data/online-valid.csv)...")
    headers = {"User-Agent": "phishtank/malicious_link_defuser"}
    try:
        resp = requests.get("https://data.phishtank.com/data/online-valid.csv", headers=headers, timeout=30)
        if resp.status_code == 200 and len(resp.text) > 1000:
            with open(snapshot_path, "w", encoding="utf-8") as f:
                f.write(resp.text)
            reader = csv.DictReader(io.StringIO(resp.text))
            for row in reader:
                url = row.get("url", "").strip()
                sub_time = row.get("submission_time", "").strip()
                if not sub_time:
                    sub_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
                if url:
                    records.append({
                        "url": url,
                        "label": 1,
                        "source": "phishtank",
                        "collected_at": sub_time
                    })
                    if len(records) >= max_count:
                        break
            print(f"[+] PhishTank: snapshot saved to {snapshot_path} ({len(records)} URLs)")
        else:
            print(f"[-] PhishTank returned status {resp.status_code}")
    except Exception as e:
        print(f"[-] PhishTank download failed: {e}")

    return records


def build_dataset(target_legit: int = 50000, max_domains: int = 20000,
                  include_phishtank: bool = True, output_csv: str = DEFAULT_OUTPUT,
                  threads: int = 50, timeout: int = 5):
    """Orchestrates dataset construction, feature extraction, and reporting."""
    ensure_dir(os.path.dirname(output_csv))
    start_time = time.time()

    # 1. Download Tranco top domains
    tranco_domains = download_tranco_domains(limit=max_domains)

    # 2. Crawl legit URLs
    legit_records = collect_legit_urls(tranco_domains, target_count=target_legit, max_workers=threads, timeout=timeout)

    # 3. Download OpenPhish public feed
    openphish_records = download_openphish_feed()

    # 4. Complement with PhishTank if enabled to balance dataset size
    phishing_records = openphish_records
    seen_phish = {r["url"] for r in openphish_records}

    if include_phishtank:
        phishtank_records = download_phishtank_feed(max_count=len(legit_records))
        for r in phishtank_records:
            if r["url"] not in seen_phish:
                seen_phish.add(r["url"])
                phishing_records.append(r)

    all_records = legit_records + phishing_records
    print(f"\n[*] Total raw URLs collected: {len(all_records)} (Legit: {len(legit_records)}, Phishing: {len(phishing_records)})")

    # 5. Extract 16 features on every URL
    print("[*] Extracting 16 lexical structural features on all URLs using extract_features()...")
    rows = []
    for r in all_records:
        feats = extract_features(r["url"])
        row = dict(feats)
        row["label"] = r["label"]
        row["url"] = r["url"]
        row["source"] = r["source"]
        row["collected_at"] = r["collected_at"]
        rows.append(row)

    df = pd.DataFrame(rows)
    df.to_csv(output_csv, index=False)
    print(f"[+] Dataset saved to {output_csv} ({len(df)} rows, {len(df.columns)} columns)")

    # 6. Print class balance and per-class stats
    print_dataset_diagnostics(df)
    print(f"[+] Build completed in {time.time() - start_time:.1f}s")
    return df


def print_dataset_diagnostics(df: pd.DataFrame):
    """Prints class balance and per-class means for key lexical path features."""
    total = len(df)
    legit = df[df["label"] == 0]
    phish = df[df["label"] == 1]

    print("\n" + "=" * 65)
    print("DATASET v3 CLASS BALANCE & FEATURE HEALTH REPORT")
    print("=" * 65)
    print(f"Total Samples: {total:,}")
    print(f"Legit (0)    : {len(legit):,} ({len(legit)/total*100:.1f}%)")
    print(f"Phishing (1) : {len(phish):,} ({len(phish)/total*100:.1f}%)")
    print("-" * 65)
    print("Per-Class Feature Means:")
    print(f"  Feature               Legit (0)      Phishing (1)")
    print(f"  length_url         :  {legit['length_url'].mean():8.2f}       {phish['length_url'].mean():8.2f}")
    print(f"  qty_slash_url      :  {legit['qty_slash_url'].mean():8.2f}       {phish['qty_slash_url'].mean():8.2f}")
    print(f"  qty_params         :  {legit['qty_params'].mean():8.2f}       {phish['qty_params'].mean():8.2f}")
    print("-" * 65)

    # Path share analysis (ensuring both legit and phishing have paths)
    legit_with_path = (legit["qty_slash_url"] >= 3).mean() * 100
    phish_with_path = (phish["qty_slash_url"] >= 3).mean() * 100
    print(f"URLs with path depth (qty_slash >= 3):")
    print(f"  Legit    : {legit_with_path:.1f}%")
    print(f"  Phishing : {phish_with_path:.1f}%")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build Malicious Link Defuser Dataset v3")
    parser.add_argument("--target-legit", type=int, default=50000, help="Target number of legit URLs")
    parser.add_argument("--max-domains", type=int, default=20000, help="Maximum Tranco domains to process")
    parser.add_argument("--threads", type=int, default=50, help="Crawler thread pool size")
    parser.add_argument("--timeout", type=int, default=5, help="HTTP request timeout in seconds")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT, help="Output CSV path")
    parser.add_argument("--no-phishtank", action="store_true", help="Do not include PhishTank feed")
    args = parser.parse_args()

    build_dataset(
        target_legit=args.target_legit,
        max_domains=args.max_domains,
        include_phishtank=not args.no_phishtank,
        output_csv=args.output,
        threads=args.threads,
        timeout=args.timeout
    )

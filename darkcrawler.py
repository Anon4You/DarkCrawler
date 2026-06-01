#!/usr/bin/env python3
# DarkCrawler CLI - Stable Tor Onion Crawler & Threat Analyzer for Termux
# Version: 2.0
# Author: Alienkrishn [Anon4You]

import requests
from bs4 import BeautifulSoup
from stem import Signal
from stem.control import Controller
from urllib.parse import urljoin, urlparse
import time
import re
import random
import sys
import os
from requests.exceptions import RequestException, ConnectionError, Timeout
from datetime import datetime
from collections import Counter
import argparse
from rich.console import Console
from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich.panel import Panel

console = Console()

VERSION = "2.0"
AUTHOR = "Alienkrishn [Anon4You]"

# ----------------------------------------------------------------------
def print_banner():
    logo = Text("DarkCrawler CLI", style="bold red")
    subtitle = Text("Stable Tor Onion Crawler – Threat Detection", style="green")
    version_line = Text(f"Version {VERSION}  |  Author: {AUTHOR}", style="dim white")
    osint = Text("Termux edition | ethical OSINT use only", style="dim white")
    console.print(logo, justify="center")
    console.print(subtitle, justify="center")
    console.print(version_line, justify="center")
    console.print(osint, justify="center")
    console.print()

def show_about():
    about_text = Panel(
        "[bold cyan]DarkCrawler CLI[/bold cyan]\n\n"
        "A lightweight Tor onion crawler with threat detection and plain‑text reporting.\n"
        "Designed for Termux and ethical OSINT investigations.\n\n"
        f"[bold]Version:[/bold] {VERSION}\n"
        f"[bold]Author:[/bold] {AUTHOR}\n"
        "[bold]License:[/bold] Educational use only\n"
        "[bold]Features:[/bold]\n"
        "  • Crawls .onion sites via Tor SOCKS proxy\n"
        "  • Detects illegal keywords (high/medium/low)\n"
        "  • Identifies marketplace goods\n"
        "  • Saves a detailed TXT report\n"
        "  • Interactive menu + command‑line mode\n"
        "  • Graceful Ctrl+C handling\n\n"
        "[yellow]Use responsibly and only on sites you own or have permission to test.[/yellow]",
        title="About DarkCrawler CLI",
        border_style="blue"
    )
    console.print(about_text)

def log_info(msg):
    console.print(f"[bold blue][*][/bold blue] {msg}")

def log_success(msg):
    console.print(f"[bold green][✓][/bold green] {msg}")

def log_warning(msg):
    console.print(f"[bold yellow][!][/bold yellow] {msg}")

def log_error(msg):
    console.print(f"[bold red][✗][/bold red] {msg}")

# ----------------------------------------------------------------------
# Configuration
TOR_SOCKS_PROXY = 'socks5h://127.0.0.1:9050'
TOR_CONTROL_PORT = 9051
CRAWL_DELAY = 7
MAX_DEPTH = 3
MAX_PAGES = 50
RETRY_COUNT = 3
BACKOFF_FACTOR = 4
RENEW_CIRCUIT_EVERY = 5

ONION_URL_REGEX = re.compile(r'^https?://[a-z2-7]{56}\.onion(?:/|$)')
BLACKLIST_PATHS = set(['/register.php', '/login.php', '/signup', '/login', '/logout'])

DANGEROUS_KEYWORDS = {
    'high': [
        'assassination', 'terrorism', 'child abuse', 'child pornography',
        'human trafficking', 'weapons for sale', 'firearms for sale',
        'explosives for sale', 'hitman', 'contract killing', 'drug trafficking',
        'hack for hire', 'ddos for hire', 'blackmail', 'extortion',
        'ransomware', 'credit card fraud', 'bank credentials',
        'stolen data', 'data breach'
    ],
    'medium': [
        'drugs for sale', 'weed for sale', 'cocaine for sale', 'heroin for sale',
        'firearms', 'weapons', 'fake documents', 'fake id', 'stolen credit cards',
        'doxing', 'doxxing'
    ],
    'low': [
        'counterfeit', 'fake money', 'pirated software', 'cracked accounts',
        'netflix account', 'premium accounts'
    ]
}

MARKETPLACE_CATEGORIES = {
    'drugs': ['cocaine', 'heroin', 'meth', 'weed', 'marijuana', 'lsd', 'ecstasy', 'mdma', 'opioids', 'fentanyl'],
    'weapons': ['firearm', 'gun', 'rifle', 'pistol', 'ammunition', 'explosives', 'grenade', 'silencer'],
    'digital_goods': ['credit cards', 'accounts', 'credentials', 'database', 'malware', 'ransomware', 'botnet'],
    'fraud': ['fake id', 'counterfeit', 'passport', 'driver license', 'documents'],
    'services': ['hacking', 'ddos', 'phishing', 'carding', 'doxing', 'hitman', 'assassination']
}

# ----------------------------------------------------------------------
# Tor utilities
def renew_tor_identity(password):
    try:
        with Controller.from_port(port=TOR_CONTROL_PORT) as controller:
            controller.authenticate(password=password)
            controller.signal(Signal.NEWNYM)
            log_info("Tor circuit renewed")
            time.sleep(10)
    except Exception as e:
        log_warning(f"Failed to renew Tor identity: {e}")

def create_tor_session():
    session = requests.Session()
    session.proxies = {'http': TOR_SOCKS_PROXY, 'https': TOR_SOCKS_PROXY}
    user_agents = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Safari/605.1.15',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0 Safari/537.36 Edg/114.0',
    ]
    session.headers.update({
        'User-Agent': random.choice(user_agents),
        'Accept-Language': 'en-US,en;q=0.9',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        'Connection': 'keep-alive',
        'DNT': '1'
    })
    return session

def test_tor_connection(session):
    try:
        response = session.get("https://check.torproject.org/api/ip", timeout=30)
        data = response.json()
        if data.get("IsTor"):
            log_success("Tor connection successful")
            return True
        else:
            log_warning("Tor test ambiguous, continuing anyway")
            return False
    except Exception as e:
        log_error(f"Tor test failed: {e}")
        return False

def is_valid_onion_url(url):
    return bool(ONION_URL_REGEX.match(url))

def get_with_retries(url, session, retries=RETRY_COUNT, backoff=BACKOFF_FACTOR):
    last_exc = None
    for attempt in range(1, retries+1):
        try:
            resp = session.get(url, timeout=60)
            resp.raise_for_status()
            return resp
        except Timeout:
            log_warning(f"Attempt {attempt}/{retries} timed out")
            last_exc = Timeout(f"Timeout after 60s")
        except ConnectionError as e:
            if "0x04" in str(e):
                log_warning(f"Attempt {attempt}/{retries}: Host unreachable (site offline?)")
            else:
                log_warning(f"Attempt {attempt}/{retries}: Connection error - {e}")
            last_exc = e
        except RequestException as e:
            log_warning(f"Attempt {attempt}/{retries} failed: {e}")
            last_exc = e
        if attempt < retries:
            time.sleep(backoff * (2**(attempt-1)))
    log_error(f"All {retries} attempts failed for {url}")
    raise last_exc

# ----------------------------------------------------------------------
# Content analysis
def analyze_content(text, url):
    threats = {'high': [], 'medium': [], 'low': []}
    text_lower = text.lower()
    for severity, keywords in DANGEROUS_KEYWORDS.items():
        for kw in keywords:
            if kw.lower() in text_lower:
                threats[severity].append(kw)
    return threats

def analyze_marketplace_goods(text):
    goods = {cat: Counter() for cat in MARKETPLACE_CATEGORIES}
    text_lower = text.lower()
    for category, keywords in MARKETPLACE_CATEGORIES.items():
        for kw in keywords:
            cnt = len(re.findall(r'\b' + re.escape(kw.lower()) + r'\b', text_lower))
            if cnt:
                goods[category][kw] += cnt
    return goods

def scrape_onion_url(url, session):
    parsed = urlparse(url)
    if parsed.path in BLACKLIST_PATHS:
        return None, None, None
    try:
        response = get_with_retries(url, session)
        soup = BeautifulSoup(response.text, 'lxml')
        title = soup.title.string.strip() if soup.title and soup.title.string else 'No Title'
        for script in soup(["script", "style"]):
            script.decompose()
        text = soup.get_text(separator=' ', strip=True)
        return title, text, soup
    except Exception:
        return None, None, None

def extract_onion_links(base_url, soup):
    links = set()
    for a in soup.find_all('a', href=True):
        href = a['href'].strip()
        full = urljoin(base_url, href)
        if is_valid_onion_url(full):
            links.add(full)
    return links

# ----------------------------------------------------------------------
# Crawling with Ctrl+C handling and summary
def crawl_site(start_url, session, max_depth, max_pages, tor_password=None):
    crawled = set()
    to_crawl = [(start_url, 0)]
    threat_findings = []
    page_count = 0
    interrupted = False

    console.print()

    try:
        with Progress(
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False
        ) as progress:
            task = progress.add_task("", total=max_pages)

            while to_crawl and len(crawled) < max_pages:
                current_url, depth = to_crawl.pop(0)
                if current_url in crawled or depth > max_depth:
                    continue

                console.print(f"[cyan]Fetching:[/cyan] {current_url[:80]}")

                title, text, soup = scrape_onion_url(current_url, session)
                if title and text:
                    threats = analyze_content(text, current_url)
                    goods = analyze_marketplace_goods(text)
                    if any(threats.values()):
                        threat_findings.append({
                            'url': current_url,
                            'title': title,
                            'content': text,
                            'threats': threats,
                            'marketplace_goods': goods
                        })
                        console.print()
                        for sev, kwlist in threats.items():
                            if kwlist:
                                color = 'red' if sev == 'high' else 'yellow' if sev == 'medium' else 'white'
                                console.print(f"  [bold {color}]{sev.upper()}[/]: {', '.join(kwlist)}")
                        log_warning(f"Threat detected on {current_url}")
                        console.print()

                    crawled.add(current_url)
                    page_count += 1
                    progress.update(task, advance=1)

                    if depth < max_depth and soup:
                        links = extract_onion_links(current_url, soup)
                        for link in links:
                            if link not in crawled:
                                to_crawl.append((link, depth+1))

                    if tor_password and len(crawled) % RENEW_CIRCUIT_EVERY == 0:
                        try:
                            renew_tor_identity(tor_password)
                        except Exception:
                            pass
                else:
                    crawled.add(current_url)
                    page_count += 1
                    progress.update(task, advance=1)

                time.sleep(CRAWL_DELAY)

    except KeyboardInterrupt:
        console.print("\n[bold red]⚠️  Interrupted by user (Ctrl+C)[/bold red]")
        console.print("[yellow]Partial results saved if any threats were found.[/yellow]")
        interrupted = True

    # Summary
    if page_count == 0:
        console.print("[yellow]No pages were crawled.[/yellow]")
    else:
        console.print(f"[green]Crawled {page_count} out of {max_pages} max pages.[/green]")
        if page_count < max_pages:
            console.print(f"[dim](The site had fewer pages than the limit.)[/dim]")

    if interrupted:
        console.print("[yellow]Scan was interrupted. Partial results below.[/yellow]")

    return threat_findings, page_count

# ----------------------------------------------------------------------
# TXT report generation
def save_threats_txt(threat_findings, filename="darkweb_threat_report.txt"):
    if not threat_findings:
        return
    try:
        f = open(filename, 'w', encoding='utf-8')
    except OSError as e:
        log_error(f"Cannot write report to {filename}: {e}")
        return
    with f:
        f.write("="*70 + "\n")
        f.write("DARKWEB THREAT INTELLIGENCE REPORT\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("="*70 + "\n\n")

        total_threats = len(threat_findings)
        high_cnt = sum(1 for t in threat_findings if t['threats']['high'])
        med_cnt = sum(1 for t in threat_findings if t['threats']['medium'])
        low_cnt = sum(1 for t in threat_findings if t['threats']['low'])

        f.write("EXECUTIVE SUMMARY\n")
        f.write("-"*70 + "\n")
        f.write(f"Total pages with threats : {total_threats}\n")
        f.write(f"High severity threats    : {high_cnt}\n")
        f.write(f"Medium severity threats  : {med_cnt}\n")
        f.write(f"Low severity threats     : {low_cnt}\n\n")

        marketplace_totals = Counter()
        for finding in threat_findings:
            for cat, goods in finding['marketplace_goods'].items():
                marketplace_totals[cat] += sum(goods.values())
        if marketplace_totals:
            f.write("MARKETPLACE GOODS OVERVIEW\n")
            f.write("-"*70 + "\n")
            for cat, total in marketplace_totals.most_common():
                f.write(f"{cat.replace('_',' ').title():15} : {total} items\n")
            f.write("\n")

        f.write("RECOMMENDATIONS\n")
        f.write("-"*70 + "\n")
        f.write("1. Review high severity threats immediately.\n")
        f.write("2. Monitor medium severity threats for escalation.\n")
        f.write("3. Document marketplace findings for intelligence.\n")
        f.write("4. Consider law enforcement notification for illegal activities.\n\n")

        for i, finding in enumerate(threat_findings, 1):
            f.write(f"\n{'='*70}\n")
            f.write(f"THREAT FINDING #{i}\n")
            f.write(f"URL   : {finding['url']}\n")
            f.write(f"Title : {finding['title']}\n")
            f.write("-"*70 + "\n")
            f.write("THREATS:\n")
            for severity, kwlist in finding['threats'].items():
                if kwlist:
                    f.write(f"  {severity.upper()}:\n")
                    for kw in kwlist:
                        f.write(f"    - {kw}\n")
            f.write("\nMARKETPLACE GOODS:\n")
            goods_found = False
            for cat, goods in finding['marketplace_goods'].items():
                if goods:
                    goods_found = True
                    f.write(f"  {cat.replace('_',' ').title()}:\n")
                    for item, cnt in goods.items():
                        f.write(f"    - {item} (found {cnt} times)\n")
            if not goods_found:
                f.write("  None detected.\n")
            f.write("\nCONTENT EXCERPT:\n")
            excerpt = (finding['content'][:800] + '...') if len(finding['content']) > 800 else finding['content']
            f.write(excerpt + "\n")
    log_info(f"Threat report saved to {filename}")

# ----------------------------------------------------------------------
# Interactive menu with About option
def interactive_menu():
    console.clear()
    print_banner()
    console.print("[bold cyan]Interactive Mode[/bold cyan]\n")
    console.print("1. Single URL")
    console.print("2. File with list of URLs")
    console.print("3. About")
    console.print("4. Exit")
    choice = Prompt.ask("Choose an option", choices=["1", "2", "3", "4"], default="1")
    if choice == "1":
        url = Prompt.ask("Enter .onion URL")
        if not is_valid_onion_url(url):
            log_error("Invalid .onion URL")
            return None, None, None
        depth = int(Prompt.ask("Max crawl depth", default=str(MAX_DEPTH)))
        pages = int(Prompt.ask("Max pages", default=str(MAX_PAGES)))
        return url, depth, pages
    elif choice == "2":
        list_file = Prompt.ask("Enter file path with URLs (one per line)")
        try:
            with open(list_file, 'r', encoding='utf-8') as f:
                urls = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            if not urls:
                log_error("No valid URLs in file")
                return None, None, None
            console.print(f"[green]Loaded {len(urls)} URLs[/green]")
            depth = int(Prompt.ask("Max crawl depth", default=str(MAX_DEPTH)))
            pages = int(Prompt.ask("Max pages per site", default=str(MAX_PAGES)))
            return urls, depth, pages
        except Exception as e:
            log_error(f"Failed to read file: {e}")
            return None, None, None
    elif choice == "3":
        show_about()
        input("\nPress Enter to return to menu...")
        return None, None, None
    else:
        console.print("[yellow]Exiting.[/yellow]")
        sys.exit(0)

# ----------------------------------------------------------------------
# Main with new argument handling
def main():
    parser = argparse.ArgumentParser(
        description='DarkCrawler CLI – Stable Tor Onion Crawler',
        usage='%(prog)s [-i | --url URL | --list FILE | --version | --about]'
    )
    parser.add_argument('-i', '--interactive', action='store_true', help='Launch interactive menu')
    parser.add_argument('--url', help='Single .onion URL (non-interactive mode)')
    parser.add_argument('--depth', type=int, default=MAX_DEPTH, help=f'Max crawl depth (default: {MAX_DEPTH})')
    parser.add_argument('--pages', type=int, default=MAX_PAGES, help=f'Max pages to fetch (default: {MAX_PAGES})')
    parser.add_argument('--list', help='File with list of URLs (one per line)')
    parser.add_argument('--output', default='darkweb_threat_report.txt', help='Output TXT file name')
    parser.add_argument('--tor-password', default=None, help='Tor control port password (optional)')
    parser.add_argument('--version', action='store_true', help='Show version and exit')
    parser.add_argument('--about', action='store_true', help='Show about information and exit')
    
    # If no arguments provided, print help and exit
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)
    
    args = parser.parse_args()

    # Handle version/about first
    if args.version:
        print_banner()
        sys.exit(0)
    if args.about:
        show_about()
        sys.exit(0)

    # If interactive flag is given, run interactive mode (ignore other args)
    if args.interactive:
        try:
            while True:
                result = interactive_menu()
                if result[0] is None:
                    continue
                session = create_tor_session()
                if not test_tor_connection(session):
                    console.print("[red]Tor is not working. Start Tor with 'tor &' and try again.[/red]")
                    input("Press Enter to retry...")
                    continue

                tor_pw = args.tor_password
                if not tor_pw:
                    tor_pw = Prompt.ask("Tor control port password (leave blank to skip)", default="")
                    tor_pw = tor_pw if tor_pw else None

                if isinstance(result[0], list):
                    all_threats = []
                    for url in result[0]:
                        if not is_valid_onion_url(url):
                            log_warning(f"Skipping invalid URL: {url}")
                            continue
                        console.print(f"[bold cyan][+] Starting crawl on: {url}[/bold cyan]")
                        threats, _ = crawl_site(url, session, result[1], result[2], tor_pw)
                        all_threats.extend(threats)
                    if all_threats:
                        save_threats_txt(all_threats, args.output)
                        log_warning(f"Threats found – review {args.output}")
                    else:
                        log_success("No threats detected.")
                else:
                    threats, _ = crawl_site(result[0], session, result[1], result[2], tor_pw)
                    if threats:
                        save_threats_txt(threats, args.output)
                        log_warning(f"Threats found – review {args.output}")
                    else:
                        log_success("No threats detected.")

                if not Confirm.ask("Run another scan?", default=False):
                    break
        except KeyboardInterrupt:
            console.print("\n[bold red]⚠️  Exited by user[/bold red]")
            sys.exit(0)
        return

    # Non-interactive mode (requires either --url or --list)
    if not args.url and not args.list:
        parser.error("Either --url or --list must be provided when not using -i/--interactive")

    print_banner()
    session = create_tor_session()
    if not test_tor_connection(session):
        console.print("[red]Tor is not working. Start Tor with 'tor &' and try again.[/red]")
        sys.exit(1)

    urls = []
    if args.url:
        urls.append(args.url)
    if args.list:
        try:
            with open(args.list, 'r', encoding='utf-8') as f:
                urls.extend([l.strip() for l in f if l.strip() and not l.startswith('#')])
        except Exception as e:
            log_error(f"Failed to read URL list: {e}")
            sys.exit(1)

    all_threats = []
    for url in urls:
        if not is_valid_onion_url(url):
            log_warning(f"Skipping invalid URL: {url}")
            continue
        console.print(f"[bold cyan][+] Starting crawl on: {url}[/bold cyan]")
        threats, _ = crawl_site(url, session, args.depth, args.pages, args.tor_password)
        all_threats.extend(threats)

    if all_threats:
        save_threats_txt(all_threats, args.output)
        log_warning(f"Threats found – review {args.output}")
    else:
        log_success("No threats detected.")

if __name__ == "__main__":
    main()

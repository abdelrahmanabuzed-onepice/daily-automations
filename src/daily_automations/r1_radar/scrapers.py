"""Bounded public listing readers. Network failures produce empty results."""
import hashlib
import os
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from daily_automations.core.ip_redactor import redact_data


def fetch_page(url, timeout=5.0, no_network=False):
    if no_network:
        return {'status': 'offline', 'html': ''}
    if urlsplit(url).scheme not in {'http', 'https'}:
        return {'status': 'error', 'html': '', 'error': 'unsupported_scheme'}
    try:
        req = Request(url, headers={'User-Agent': 'DailyAutomations/1.0 (personal opportunity reader)', 'Accept': 'text/html,application/json'})
        with urlopen(req, timeout=timeout) as response:
            return {'status': 'ok', 'http_status': response.status,
                    'html': response.read(2_000_001)[:2_000_000].decode('utf-8', errors='replace')}
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return {'status': 'blocked' if status == 403 else 'error', 'http_status': status, 'html': ''}
    except (OSError, ValueError, TimeoutError) as exc:
        return {'status': 'error', 'html': '', 'error': type(exc).__name__}


def fetch_html(url, timeout=5.0, no_network=False):
    return fetch_page(url, timeout, no_network)['html']


class _Node:
    def __init__(self, tag='', attrs=()):
        self.tag, self.attrs, self.children = tag, dict(attrs), []

    def walk(self):
        yield self
        for child in self.children:
            if isinstance(child, _Node):
                yield from child.walk()

    def text(self):
        if self.tag in {'script', 'style'}:
            return ''
        return ' '.join(child.text() if isinstance(child, _Node) else child for child in self.children).strip()


class _Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _Node()
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = _Node(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}:
            self.stack.append(node)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        self.stack[-1].children.append(data)


def _parse(html_doc, platform, base_url):
    tree = _Tree()
    tree.feed(html_doc)
    leads, seen = [], set()
    for node in tree.root.walk():
        if node.tag != 'h2':
            continue
        link = next((n for n in node.walk() if n.tag == 'a' and n.attrs.get('href')), None)
        if link is None or not node.text():
            continue
        url = urljoin(base_url, link.attrs['href'])
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        # A heading must link to an actual listing, rather than navigation.
        if not any(part in urlsplit(url).path for part in ('/project/', '/jobs/')):
            continue
        seen.add(url)
        lead_id = platform + '_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        leads.append({'id': lead_id, 'lead_id': lead_id, 'platform': platform,
                      'title': node.text(), 'url': url, 'description': '', 'summary': ''})
    # Enrich heading records from their containing listing card/row.
    for node in tree.root.walk():
        classes = node.attrs.get('class', '').split()
        if not set(classes).intersection({'project-row', 'job-card'}):
            continue
        for lead in leads:
            if any(n.tag == 'a' and urljoin(base_url, n.attrs.get('href', '')) == lead['url'] for n in node.walk()):
                lead['description'] = lead['summary'] = node.text()
                for n in node.walk():
                    cls = n.attrs.get('class', '').split()
                    if 'company' in cls:
                        lead['company_or_client'] = n.text()
                    if 'budget' in cls:
                        lead['location_or_budget'] = n.text()
    return redact_data(leads)


def parse_mostaql_html(html_doc, base_url='https://mostaql.com'):
    return _parse(html_doc, 'mostaql', base_url)


def parse_wuzzuf_html(html_doc, base_url='https://wuzzuf.net'):
    return _parse(html_doc, 'wuzzuf', base_url)


def scrape_mostaql(url=None, timeout=5.0, no_network=False):
    url = url or os.environ.get('MOSTAQL_URL', 'https://mostaql.com/projects')
    return parse_mostaql_html(fetch_html(url, timeout, no_network), url)


def scrape_wuzzuf(url=None, timeout=5.0, no_network=False):
    url = url or os.environ.get('WUZZUF_URL', 'https://wuzzuf.net/search/jobs/?q=python%20automation')
    return parse_wuzzuf_html(fetch_html(url, timeout, no_network), url)


def scrape_all(no_network=False, mostaql_url=None, wuzzuf_url=None, timeout=5.0):
    return scrape_mostaql(mostaql_url, timeout, no_network) + scrape_wuzzuf(wuzzuf_url, timeout, no_network)


def collect_opportunities_report(no_network=False, timeout=5.0):
    """Keep partial results while exposing blocked, failed, or empty sources."""
    sources, leads = {}, []
    for name, url, parse in (
        ('mostaql', os.environ.get('MOSTAQL_URL', 'https://mostaql.com/projects'), parse_mostaql_html),
        ('wuzzuf', os.environ.get('WUZZUF_URL', 'https://wuzzuf.net/search/jobs/?q=python%20automation'), parse_wuzzuf_html),
    ):
        page = fetch_page(url, timeout=timeout, no_network=no_network)
        entries = parse(page.pop('html'), url)
        page['listing_count'] = len(entries)
        if page['status'] == 'ok' and not entries:
            page['status'] = 'empty_or_changed'
        sources[name] = page
        leads.extend(entries)
    return {'leads': leads, 'sources': sources}

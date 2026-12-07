"""Bounded public listing readers. Network failures produce empty results."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import socket
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from daily_automations.core.ip_redactor import redact_data

_XML_FORBIDDEN_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CLOUD_META_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "instance-data", "metadata"})
_BLOCKED_INTERNAL_SUFFIXES = (".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")


def _is_blocked_imds_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or str(addr) in ("100.100.100.200", "fd00:ec2::254")
    )


def _is_ssrf_blocked_url(url: str) -> str | None:
    raw_url = url or ""
    low_url = raw_url.lower()
    if any(ch in raw_url for ch in ("\r", "\n", "\x00")) or "%0d" in low_url or "%0a" in low_url or "%00" in low_url:
        return "invalid_control_chars"
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return "unsupported_scheme"
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return "unsupported_scheme"
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host or host in _CLOUD_META_HOSTS or host.endswith(_BLOCKED_INTERNAL_SUFFIXES):
        return "ssrf_blocked"
    try:
        addr = ipaddress.ip_address(host.split("%", 1)[0])
        if _is_blocked_imds_addr(addr):
            return "ssrf_blocked"
        return None
    except ValueError:
        pass

    if host != "localhost":
        try:
            infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        for info in infos:
            try:
                resolved = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
            except ValueError:
                continue
            if _is_blocked_imds_addr(resolved):
                return "ssrf_blocked"
    return None


class _SafeRedirectHandler(HTTPRedirectHandler):
    """Validate redirect targets via _is_ssrf_blocked_url before following HTTP redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        reason = _is_ssrf_blocked_url(newurl)
        if reason:
            raise ValueError(reason)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

_DEFAULT_HEADERS = {
    'User-Agent': (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
    ),
    'Accept': 'text/html,application/json,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9,ar;q=0.8',
}
_TAG_RE = re.compile(r'<[^>]+>')
_WS_RE = re.compile(r'\s+')


def _strip_html(text):
    if not text:
        return ''
    return _WS_RE.sub(' ', _TAG_RE.sub(' ', html.unescape(str(text)))).strip()


def fetch_page(url, timeout=5.0, no_network=False, headers=None):
    if no_network:
        return {'status': 'offline', 'html': ''}
    block_reason = _is_ssrf_blocked_url(url)
    if block_reason:
        return {'status': 'error', 'html': '', 'error': block_reason}
    req_headers = dict(_DEFAULT_HEADERS)
    if headers:
        req_headers.update(headers)
    try:
        safe_timeout = float(timeout)
    except (TypeError, ValueError):
        safe_timeout = 5.0
    if not math.isfinite(safe_timeout):
        safe_timeout = 5.0
    safe_timeout = max(0.2, min(safe_timeout, 30.0))
    try:
        req = Request(url, headers=req_headers)
        opener = build_opener(_SafeRedirectHandler)
        with opener.open(req, timeout=safe_timeout) as response:
            body = response.read(2_000_001)[:2_000_000].decode('utf-8', errors='replace')
            return {'status': 'ok', 'http_status': response.status, 'html': body}
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return {'status': 'blocked' if status == 403 else 'error', 'http_status': status, 'html': ''}
    except (OSError, ValueError, TimeoutError) as exc:
        msg = str(exc)
        err = msg if msg in ("invalid_control_chars", "unsupported_scheme", "ssrf_blocked") else type(exc).__name__
        return {'status': 'error', 'html': '', 'error': err}


def fetch_html(url, timeout=5.0, no_network=False, headers=None):
    return fetch_page(url, timeout, no_network, headers=headers)['html']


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


def parse_wuzzuf_json(raw_doc, base_url='https://wuzzuf.net'):
    if not raw_doc:
        return []
    try:
        payload = json.loads(raw_doc)
    except (ValueError, TypeError):
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get('data'), list):
        return []
    leads, seen = [], set()
    for item in payload['data'][:40]:
        if not isinstance(item, dict):
            continue
        attrs = item.get('attributes') if isinstance(item.get('attributes'), dict) else {}
        title = str(attrs.get('title') or '').strip()
        rel_uri = str(attrs.get('uri') or '').strip()
        if not rel_uri and attrs.get('slug'):
            rel_uri = f"jobs/p/{attrs['slug']}"
        if not title or not rel_uri:
            continue
        url = urljoin(base_url.rstrip('/') + '/', rel_uri.lstrip('/'))
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        seen.add(url)
        desc = _strip_html(attrs.get('description') or attrs.get('requirements') or '')
        lead_id = 'wuzzuf_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        record = {
            'id': lead_id,
            'lead_id': lead_id,
            'platform': 'wuzzuf',
            'title': title,
            'url': url,
            'description': desc[:800],
            'summary': desc[:400],
        }
        if attrs.get('workTypes'):
            record['location_or_budget'] = str(attrs.get('workTypes'))
        leads.append(record)
    return redact_data(leads)


def parse_remoteok_json(raw_doc, base_url='https://remoteok.com', limit=40):
    if not raw_doc:
        return []
    try:
        payload = json.loads(raw_doc)
    except (ValueError, TypeError):
        return []
    if not isinstance(payload, list):
        return []
    leads, seen = [], set()
    for item in payload:
        if not isinstance(item, dict):
            continue
        title = str(item.get('position') or '').strip()
        raw_url = str(item.get('url') or '').strip()
        if not title or not raw_url:
            continue
        url = urljoin(base_url, raw_url)
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        seen.add(url)
        tags = [str(t).strip() for t in (item.get('tags') or []) if str(t).strip()]
        desc_text = _strip_html(item.get('description') or '')
        combined_desc = f"{' '.join(tags)} {desc_text}".strip()
        lead_id = 'remoteok_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        record = {
            'id': lead_id,
            'lead_id': lead_id,
            'platform': 'remoteok',
            'title': title,
            'url': url,
            'description': combined_desc[:900],
            'summary': combined_desc[:400],
        }
        if item.get('company'):
            record['company_or_client'] = str(item['company']).strip()
        if item.get('location'):
            record['location_or_budget'] = str(item['location']).strip()
        leads.append(record)
        if len(leads) >= limit:
            break
    return redact_data(leads)


def parse_rss_xml(xml_doc, platform='weworkremotely', base_url='https://weworkremotely.com', limit=40):
    if not xml_doc or '<item' not in xml_doc or _XML_FORBIDDEN_RE.search(xml_doc):
        return []
    try:
        root = ET.fromstring(xml_doc)
    except ET.ParseError:
        return []
    leads, seen = [], set()
    for item in root.findall('.//item'):
        title = (item.findtext('title') or '').strip()
        raw_link = (item.findtext('link') or '').strip()
        if not title or not raw_link:
            continue
        url = urljoin(base_url, raw_link)
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        seen.add(url)
        desc = _strip_html(item.findtext('description') or '')
        lead_id = platform + '_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        leads.append({
            'id': lead_id,
            'lead_id': lead_id,
            'platform': platform,
            'title': title,
            'url': url,
            'description': desc[:900],
            'summary': desc[:400],
        })
        if len(leads) >= limit:
            break
    return redact_data(leads)


def parse_nafezly_html(html_doc, base_url='https://nafezly.com'):
    """Parse Nafezly public projects HTML into redacted lead dictionaries."""
    if not html_doc:
        return []
    tree = _Tree()
    tree.feed(html_doc)
    leads, seen = [], set()
    for node in tree.root.walk():
        if node.tag != 'div':
            continue
        links = [
            n for n in node.walk()
            if n.tag == 'a' and '/project/' in n.attrs.get('href', '') and 'create' not in n.attrs.get('href', '').lower()
        ]
        if not links:
            continue
        unique_urls = {urljoin(base_url, n.attrs['href']) for n in links}
        if len(unique_urls) != 1:
            continue
        link = next((n for n in links if n.text().strip()), links[0])
        title = link.text().strip()
        if not title:
            continue
        url = urljoin(base_url, link.attrs['href'])
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        # Only match immediate card rows containing an h3 summary or compact block
        h3 = next((n for n in node.walk() if n.tag == 'h3'), None)
        if h3 is None:
            continue
        desc = _WS_RE.sub(' ', h3.text()).strip()
        if len(desc) < 10:
            continue
        seen.add(url)
        budget = ''
        for cand in node.walk():
            if cand.tag == 'span' and 'fa-usd-circle' in cand.attrs.get('class', '').split():
                # Find nearest parent span text containing the currency budget (e.g. "25 - 50 $")
                pass
        for cand in node.walk():
            if cand.tag == 'span':
                has_usd = any(
                    sub.tag == 'span' and 'fa-usd-circle' in sub.attrs.get('class', '').split()
                    for sub in cand.children if isinstance(sub, _Node)
                )
                if has_usd:
                    cand_txt = _WS_RE.sub(' ', cand.text()).strip()
                    if cand_txt:
                        budget = cand_txt[:80]
                        break
        if not budget:
            m_budget = re.search(r'(الميزانية\s*(?:المتوفرة)?\s*:?\s*[^\n]+)', desc)
            if m_budget:
                budget = m_budget.group(1).strip()[:80]
        lead_id = 'nafezly_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        record = {
            'id': lead_id,
            'lead_id': lead_id,
            'platform': 'nafezly',
            'title': title,
            'url': url,
            'description': desc[:900],
            'summary': desc[:400],
        }
        if budget:
            record['location_or_budget'] = budget
        leads.append(record)
    return redact_data(leads)


def parse_kafiil_html(html_doc, base_url='https://kafiil.com'):
    """Parse Kafiil programming projects HTML, skipping closed/in-progress cards."""
    if not html_doc:
        return []
    tree = _Tree()
    tree.feed(html_doc)
    leads, seen = [], set()
    _closed_statuses = {'قيد التنفيذ', 'جاري التنفيذ', 'مكتمل', 'مغلق', 'ملغي', 'ملغى', 'منتهي', 'منتهية', 'بانتظار', 'معلق', 'closed', 'completed'}
    for node in tree.root.walk():
        classes = node.attrs.get('class', '').split()
        if 'project-box' not in classes:
            continue
        link = next(
            (
                n for n in node.walk()
                if n.tag == 'a' and '/project/' in n.attrs.get('href', '') and 'create' not in n.attrs.get('href', '').lower()
            ),
            None,
        )
        if link is None:
            continue
        tag_span = next((n for n in link.walk() if n.tag == 'span' and 'tag' in n.attrs.get('class', '').split()), None)
        status_label = tag_span.text().strip() if tag_span else ''
        if status_label and any(closed in status_label.lower() for closed in _closed_statuses):
            continue
        raw_title = link.text().strip()
        if status_label and raw_title.startswith(status_label):
            raw_title = raw_title[len(status_label):].strip()
        if not raw_title:
            continue
        url = urljoin(base_url, link.attrs['href'])
        if urlsplit(url).scheme not in {'http', 'https'} or url in seen:
            continue
        seen.add(url)
        price_node = next((n for n in node.walk() if n.tag == 'p' and 'price' in n.attrs.get('class', '').split()), None)
        info_node = next((n for n in node.walk() if n.tag == 'p' and 'info-content' in n.attrs.get('class', '').split()), None)
        desc = _WS_RE.sub(' ', info_node.text()).strip() if info_node else raw_title
        budget = _WS_RE.sub(' ', price_node.text()).strip() if price_node else ''
        lead_id = 'kafiil_' + hashlib.sha256(url.encode()).hexdigest()[:20]
        record = {
            'id': lead_id,
            'lead_id': lead_id,
            'platform': 'kafiil',
            'title': raw_title,
            'url': url,
            'description': desc[:900],
            'summary': desc[:400],
        }
        if budget:
            record['location_or_budget'] = budget
        leads.append(record)
    return redact_data(leads)


def scrape_mostaql(url=None, timeout=5.0, no_network=False):
    url = url or os.environ.get('MOSTAQL_URL', 'https://mostaql.com/projects')
    return parse_mostaql_html(fetch_html(url, timeout, no_network), url)


def scrape_nafezly(url=None, timeout=6.0, no_network=False):
    url = url or os.environ.get('NAFEZLY_URL', 'https://nafezly.com/projects')
    return parse_nafezly_html(fetch_html(url, timeout, no_network), 'https://nafezly.com')


def scrape_kafiil(url=None, timeout=6.0, no_network=False):
    url = url or os.environ.get('KAFIIL_URL', 'https://kafiil.com/projects/programming-web-and-application-development-2')
    return parse_kafiil_html(fetch_html(url, timeout, no_network), 'https://kafiil.com')


def scrape_wuzzuf(url=None, timeout=5.0, no_network=False):
    url = url or os.environ.get('WUZZUF_URL', 'https://wuzzuf.net/search/jobs/?q=python%20automation')
    page = fetch_page(url, timeout, no_network)
    entries = parse_wuzzuf_html(page['html'], url) if page['status'] == 'ok' else []
    if page['status'] == 'blocked' or (page['status'] == 'ok' and not entries):
        api_url = os.environ.get('WUZZUF_API_URL', 'https://wuzzuf.net/api/job?q=python')
        api_page = fetch_page(api_url, timeout, no_network, headers={'Accept': 'application/vnd.api+json, application/json, */*'})
        if api_page['status'] == 'ok':
            return parse_wuzzuf_json(api_page['html'], 'https://wuzzuf.net')
    return entries


def scrape_remoteok(url=None, timeout=8.0, no_network=False):
    url = url or os.environ.get('REMOTEOK_URL', 'https://remoteok.com/api')
    return parse_remoteok_json(fetch_html(url, timeout, no_network), 'https://remoteok.com')


def scrape_weworkremotely(url=None, timeout=8.0, no_network=False):
    url = url or os.environ.get('WWR_RSS_URL', 'https://weworkremotely.com/categories/remote-programming-jobs.rss')
    return parse_rss_xml(fetch_html(url, timeout, no_network), 'weworkremotely', 'https://weworkremotely.com')


def scrape_all(no_network=False, mostaql_url=None, wuzzuf_url=None, timeout=5.0):
    return (
        scrape_nafezly(timeout=max(timeout, 6.0), no_network=no_network)
        + scrape_kafiil(timeout=max(timeout, 6.0), no_network=no_network)
        + scrape_mostaql(mostaql_url, timeout, no_network)
        + scrape_wuzzuf(wuzzuf_url, timeout, no_network)
        + scrape_remoteok(timeout=max(timeout, 8.0), no_network=no_network)
        + scrape_weworkremotely(timeout=max(timeout, 8.0), no_network=no_network)
    )


def collect_opportunities_report(no_network=False, timeout=5.0):
    """Keep partial results while exposing blocked, failed, or empty sources."""
    sources, leads = {}, []
    source_specs = (
        ('nafezly', os.environ.get('NAFEZLY_URL', 'https://nafezly.com/projects'), parse_nafezly_html, None),
        ('kafiil', os.environ.get('KAFIIL_URL', 'https://kafiil.com/projects/programming-web-and-application-development-2'), parse_kafiil_html, None),
        ('mostaql', os.environ.get('MOSTAQL_URL', 'https://mostaql.com/projects'), parse_mostaql_html, None),
        ('wuzzuf', os.environ.get('WUZZUF_URL', 'https://wuzzuf.net/search/jobs/?q=python%20automation'), parse_wuzzuf_html, None),
        ('remoteok', os.environ.get('REMOTEOK_URL', 'https://remoteok.com/api'), parse_remoteok_json, {'Accept': 'application/json'}),
        ('weworkremotely', os.environ.get('WWR_RSS_URL', 'https://weworkremotely.com/categories/remote-programming-jobs.rss'), parse_rss_xml, {'Accept': 'application/rss+xml, application/xml, text/xml, */*'}),
    )

    def _collect_source(spec):
        name, url, parse, extra_headers = spec
        page = fetch_page(url, timeout=timeout, no_network=no_network, headers=extra_headers)
        html_or_body = page.pop('html')
        entries = parse(html_or_body, url) if name in ('nafezly', 'kafiil', 'mostaql', 'wuzzuf') else parse(html_or_body)

        # Wuzzuf HTML search is Cloudflare-protected (403 or empty challenge HTML); fall back to JSON:API.
        if name == 'wuzzuf' and (page['status'] == 'blocked' or (page['status'] == 'ok' and not entries)):
            api_url = os.environ.get('WUZZUF_API_URL', 'https://wuzzuf.net/api/job?q=python')
            api_page = fetch_page(
                api_url,
                timeout=timeout,
                no_network=no_network,
                headers={'Accept': 'application/vnd.api+json, application/json, */*'},
            )
            api_body = api_page.pop('html')
            if api_page['status'] == 'ok':
                api_entries = parse_wuzzuf_json(api_body, 'https://wuzzuf.net')
                if api_entries:
                    page = {**api_page, 'fallback': 'wuzzuf_api'}
                    entries = api_entries

        page['listing_count'] = len(entries)
        if page['status'] == 'ok' and not entries:
            page['status'] = 'empty_or_changed'
        return name, page, entries

    if no_network:
        results = [_collect_source(spec) for spec in source_specs]
    else:
        with ThreadPoolExecutor(max_workers=len(source_specs)) as pool:
            results = list(pool.map(_collect_source, source_specs))

    for name, page, entries in results:
        sources[name] = page
        leads.extend(entries)
    return {'leads': leads, 'sources': sources}

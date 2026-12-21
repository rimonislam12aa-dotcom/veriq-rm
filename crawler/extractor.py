from __future__ import annotations

import codecs
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
import json
import re
from typing import Literal, Mapping, Optional
import unicodedata
from urllib.parse import urljoin, urlparse

from crawler.dedup import canonicalize_url, normalize_domain_host
from crawler.models import MAX_PILOT_CONTENT_CHARS, MAX_PUBLIC_EXCERPT_CHARS, PublicationDateSource
from crawler.normalization import normalize_unicode_and_digits
from crawler.security import validate_public_http_url

MAX_HTML_DECODE_BYTES = 2_000_000
MAX_CANONICAL_URL_CHARS = 2048
MAX_AUTHORS_PER_DOC = 10
MAX_AUTHOR_NAME_CHARS = 120
MAX_DOI_CHARS = 128
MIN_PLAUSIBLE_PUB_YEAR = 1900

CanonicalUrlStatus = Literal[
    'absent',
    'accepted',
    'rejected_cross_domain',
    'rejected_unsafe',
    'rejected_conflicting',
    'rejected_invalid',
]
CanonicalUrlSource = Literal['link_canonical']
AuthorSource = Literal['json_ld', 'citation_meta', 'meta_tag', 'html_byline']
DoiSource = Literal['citation_meta', 'meta_tag', 'json_ld']

_IGNORED_TAGS = frozenset({
    'script',
    'style',
    'noscript',
    'nav',
    'footer',
    'aside',
    'header',
    'form',
    'button',
    'select',
    'option',
    'textarea',
    'svg',
    'template',
})
_VOID_TAGS = frozenset({
    'area',
    'base',
    'br',
    'col',
    'embed',
    'hr',
    'img',
    'input',
    'link',
    'meta',
    'param',
    'source',
    'track',
    'wbr',
})
_BLOCK_TAGS = frozenset({
    'p',
    'div',
    'article',
    'section',
    'main',
    'h1',
    'h2',
    'h3',
    'h4',
    'h5',
    'h6',
    'li',
    'br',
    'tr',
    'td',
    'th',
    'blockquote',
    'figcaption',
})
_IGNORED_ROLES = frozenset({
    'navigation',
    'banner',
    'contentinfo',
    'search',
    'menu',
    'menubar',
    'complementary',
    'dialog',
    'alertdialog',
})
_BOILERPLATE_ATTR_MARKERS = (
    'breadcrumb',
    'p-lang',
    'interlanguage',
    'vector-menu',
    'vector-toc',
    'vector-header',
    'vector-page-toolbar',
    'mw-jump-link',
    'mw-editsection',
    'sitesub',
    'contentsub',
    'noprint',
    'skip-to',
    'skip-link',
    'skiplink',
    'cookie',
    'navbox',
    'catlinks',
    'share-button',
    'social-share',
    'language-selector',
    'lang-switcher',
    'site-header',
    'site-footer',
    'global-nav',
    'top-nav',
    'sidebar',
    'reflist',
    'mw-references',
    'mw-ref',
    'printfooter',
)
_ISO_DATE_RE = re.compile(r'(\d{4})-(\d{2})-(\d{2})')
_RAW_URL_RE = re.compile(r'^https?://\S+$', re.IGNORECASE)
_INLINE_RAW_URL_RE = re.compile(r'https?://\S+', re.IGNORECASE)
_BOOL_LITERAL_RE = re.compile(r'^(?:true|false|null|none|undefined)$', re.IGNORECASE)
_CSS_TOKEN_RE = re.compile(r'^[a-z][a-z0-9]*(?:-[a-z0-9]+){2,}$')
_CHROME_EXACT_TEXT = frozenset({
    'skip to main content',
    'skip to content',
    'বিষয়বস্তুতে চলুন',
    'অনুসন্ধান',
    'select language',
    'world bank group default image',
    'home',
    'menu',
    'cancel',
})

_BINARY_CONTENT_TYPE_EXACT = frozenset({
    'application/pdf',
    'application/octet-stream',
    'application/zip',
    'application/x-zip-compressed',
    'application/gzip',
    'application/x-gzip',
    'application/x-tar',
    'application/x-rar-compressed',
    'application/x-7z-compressed',
    'application/wasm',
    'application/msword',
    'application/vnd.ms-excel',
    'application/vnd.ms-powerpoint',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
})
_BINARY_CONTENT_TYPE_PREFIXES = ('image/', 'audio/', 'video/', 'font/')
_BINARY_MAGIC_PREFIXES = (
    b'%PDF-',
    b'\x89PNG\r\n\x1a\n',
    b'\xff\xd8\xff',
    b'GIF87a',
    b'GIF89a',
    b'PK\x03\x04',
    b'\x1f\x8b\x08',
    b'\x7fELF',
)

_NON_TEXT_CODECS = frozenset({
    'base64_codec',
    'bz2_codec',
    'hex_codec',
    'quopri_codec',
    'rot_13',
    'uu_codec',
    'zlib_codec',
    'undefined',
    'unicode_escape',
    'raw_unicode_escape',
})
_HEADER_CHARSET_RE = re.compile(r';\s*charset\s*=\s*["\']?([A-Za-z0-9._-]+)["\']?', re.IGNORECASE)
_META_CHARSET_RE = re.compile(
    rb'<meta\b[^>]*?\bcharset\s*=\s*["\']?\s*([A-Za-z0-9._-]+)\s*["\']?',
    re.IGNORECASE,
)
_META_HTTP_EQUIV_RE = re.compile(
    rb'<meta\b(?=[^>]*\bhttp-equiv\s*=\s*["\']?\s*content-type\s*["\']?)[^>]*\bcontent\s*=\s*["\'][^"\']*?\bcharset\s*=\s*([A-Za-z0-9._-]+)[^"\']*["\']',
    re.IGNORECASE,
)
_XML_ENCODING_RE = re.compile(
    rb'<\?xml\b[^>]*\bencoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']',
    re.IGNORECASE,
)

_DOI_URL_PREFIX_RE = re.compile(r'^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)', re.IGNORECASE)
_DOI_CORE_RE = re.compile(r'^10\.\d{4,9}/[^\s<>"\']+$')
_DOI_SUFFIX_ALNUM_RE = re.compile(r'[a-z0-9]')

_ORG_AUTHOR_RE = re.compile(
    r'\b(?:'
    r'university|institute|ministry|department|organization|organisation|'
    r'foundation|association|society|corporation|corp\.?|inc\.?|ltd\.?|llc|'
    r'agency|commission|committee|council|authority|board|press|'
    r'publications?|publisher|news\s*agency|media\s*group|world\s+bank|'
    r'united\s+nations|wikipedia|contributors'
    r')\b',
    re.IGNORECASE,
)
_GENERIC_AUTHOR_EXACT = frozenset({
    'admin',
    'administrator',
    'staff',
    'staff writer',
    'staff reporter',
    'editor',
    'editors',
    'editorial',
    'editorial board',
    'editorial team',
    'editorial desk',
    'news desk',
    'newsdesk',
    'newsroom',
    'desk',
    'correspondent',
    'contributor',
    'contributors',
    'guest',
    'guest author',
    'anonymous',
    'unknown',
    'author',
    'writer',
    'team',
    'redaction',
    'webmaster',
    'communications',
    'press office',
    'media team',
    'public affairs',
    'web team',
})
_AUTHOR_PREFIX_RE = re.compile(r'^(?:by|author|লিখেছেন)\s*[:\-]?\s+', re.IGNORECASE)
_BYLINE_NON_NAME_RE = re.compile(r'(?:^https?://|^www\.|@|^\d+(?:[-/]\d+)*$)', re.IGNORECASE)

_NON_NAV_HREF_PREFIXES = ('#', 'javascript:', 'mailto:', 'tel:', 'data:', 'vbscript:')
_TIME_IGNORED_ANCESTORS = frozenset({'nav', 'footer', 'aside'})


@dataclass(frozen=True, slots=True)
class DecodedHtmlResult:
    text: str
    encoding: Optional[str]
    is_decodable: bool
    truncated: bool = False
    warning: Optional[str] = None


@dataclass(slots=True)
class ExtractedPage:
    title: str
    excerpt: str
    extracted_text: str
    publication_date: Optional[str]
    publication_date_raw: Optional[str]
    publication_date_source: Optional[PublicationDateSource]
    meta_robots: Optional[str]
    discovered_links: list[str]
    resource_last_modified: Optional[str] = None
    canonical_url: Optional[str] = None
    canonical_url_status: CanonicalUrlStatus = 'absent'
    canonical_url_source: Optional[CanonicalUrlSource] = None
    fetched_url: Optional[str] = None
    authors: list[str] = field(default_factory=list)
    author_source: Optional[AuthorSource] = None
    doi: Optional[str] = None
    doi_source: Optional[DoiSource] = None
    encoding_used: Optional[str] = None
    encoding_warning: Optional[str] = None
    is_decodable: bool = True
    truncated: bool = False


def _resolve_codec(raw_charset: Optional[str]) -> Optional[str]:
    if not raw_charset:
        return None
    cleaned = raw_charset.strip().strip('"\'').lower()
    if not cleaned:
        return None
    if cleaned in ('iso-8859-1', 'iso8859-1', 'iso_8859-1', 'latin1', 'latin-1', 'l1'):
        return 'cp1252'
    if cleaned in ('utf8', 'utf-8'):
        return 'utf-8'
    try:
        info = codecs.lookup(cleaned)
    except LookupError:
        return None
    if info.name in _NON_TEXT_CODECS or not getattr(info, '_is_text_encoding', True):
        return None
    return info.name


def _extract_charset_from_content_type(content_type: str) -> tuple[Optional[str], Optional[str]]:
    """Return (resolved_codec, raw_declared_charset)."""
    if not content_type:
        return None, None
    match = _HEADER_CHARSET_RE.search(content_type)
    if not match:
        return None, None
    raw = match.group(1).strip()
    return _resolve_codec(raw), raw


def _extract_declared_html_charset(head_bytes: bytes) -> tuple[Optional[str], Optional[str]]:
    sample = head_bytes[:8192]
    for pattern in (_META_CHARSET_RE, _META_HTTP_EQUIV_RE, _XML_ENCODING_RE):
        match = pattern.search(sample)
        if match:
            raw = match.group(1).decode('ascii', errors='ignore').strip()
            return _resolve_codec(raw), raw
    return None, None


def _is_binary_content_type(content_type: str) -> bool:
    if not content_type:
        return False
    mime = content_type.split(';', 1)[0].strip().lower()
    if not mime:
        return False
    if mime in _BINARY_CONTENT_TYPE_EXACT:
        return True
    return mime.startswith(_BINARY_CONTENT_TYPE_PREFIXES)


def _control_char_ratio(text: str) -> float:
    if not text:
        return 0.0
    bad = 0
    for ch in text:
        code = ord(ch)
        if (code < 32 and ch not in ('\t', '\n', '\r')) or code == 0x7F or (0x80 <= code <= 0x9F):
            bad += 1
    return bad / len(text)


def _finalize_decoded_text(
    decoded: str,
    codec: str,
    *,
    truncated: bool,
    warning: Optional[str] = None,
) -> DecodedHtmlResult:
    if _control_char_ratio(decoded) > 0.02:
        return DecodedHtmlResult(
            text='',
            encoding=None,
            is_decodable=False,
            truncated=truncated,
            warning='control_char_binary_payload',
        )
    normalized = unicodedata.normalize('NFC', decoded.replace('\x00', ''))
    return DecodedHtmlResult(
        text=normalized,
        encoding=codec,
        is_decodable=True,
        truncated=truncated,
        warning=warning,
    )


def decode_html_bytes(
    raw_bytes: bytes,
    headers: Optional[Mapping[str, str]] = None,
) -> DecodedHtmlResult:
    """
    Safely decode HTTP response bytes using Content-Type headers, BOMs, and HTML/XML
    encoding declarations without crashing on invalid charsets or corrupting binary payloads.
    """
    normalized_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    content_type = (normalized_headers.get('content-type') or '').strip()
    if _is_binary_content_type(content_type):
        return DecodedHtmlResult(
            text='',
            encoding=None,
            is_decodable=False,
            truncated=len(raw_bytes) > MAX_HTML_DECODE_BYTES,
            warning='binary_content_type',
        )

    truncated = len(raw_bytes) > MAX_HTML_DECODE_BYTES
    bounded = raw_bytes[:MAX_HTML_DECODE_BYTES]
    if not bounded or not bounded.strip():
        return DecodedHtmlResult(
            text='',
            encoding=None,
            is_decodable=False,
            truncated=truncated,
            warning='empty_payload',
        )

    # Reject UTF-16 / UTF-32 safely via explicit BOM handling first; otherwise reject NUL/binary signatures
    bom_codec: Optional[str] = None
    if bounded.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        bom_codec = 'utf-32'
    elif bounded.startswith(b'\xef\xbb\xbf'):
        bom_codec = 'utf-8-sig'
    elif bounded.startswith((b'\xff\xfe', b'\xfe\xff')):
        bom_codec = 'utf-16'

    sample = bounded[:8192]
    if bom_codec not in ('utf-16', 'utf-32'):
        if any(sample.startswith(sig) for sig in _BINARY_MAGIC_PREFIXES) or b'\x00' in sample:
            return DecodedHtmlResult(
                text='',
                encoding=None,
                is_decodable=False,
                truncated=truncated,
                warning='binary_bytes_detected',
            )

    if bom_codec is not None:
        try:
            decoded = bounded.decode(bom_codec, errors='strict')
            return _finalize_decoded_text(decoded, bom_codec, truncated=truncated)
        except UnicodeDecodeError:
            return DecodedHtmlResult(
                text='',
                encoding=None,
                is_decodable=False,
                truncated=truncated,
                warning='invalid_bom_payload',
            )

    header_codec, header_raw = _extract_charset_from_content_type(content_type)
    meta_codec, meta_raw = _extract_declared_html_charset(bounded)
    invalid_declared = (header_raw is not None and header_codec is None) or (
        meta_raw is not None and meta_codec is None
    )
    warning_acc: Optional[str] = 'invalid_declared_charset' if invalid_declared else None

    candidates: list[str] = []
    for cand in (header_codec, meta_codec, 'utf-8'):
        if cand and cand not in candidates:
            candidates.append(cand)

    for idx, codec in enumerate(candidates):
        try:
            decoded = bounded.decode(codec, errors='strict')
            final_warning = warning_acc
            if idx > 0 and (header_codec or meta_codec):
                final_warning = final_warning or 'declared_charset_fallback'
            return _finalize_decoded_text(
                decoded,
                codec,
                truncated=truncated,
                warning=final_warning,
            )
        except UnicodeDecodeError:
            continue

    # Last resort: bounded UTF-8 replacement ONLY for minor corruption on real HTML markup
    replaced = bounded.decode('utf-8', errors='replace')
    repl_count = replaced.count('\ufffd')
    repl_ratio = repl_count / max(1, len(replaced))
    looks_like_html = '<' in replaced and '>' in replaced
    if repl_count <= 2 and repl_ratio < 0.02 and looks_like_html:
        return _finalize_decoded_text(
            replaced,
            'utf-8',
            truncated=truncated,
            warning=warning_acc or 'utf8_minor_replacement',
        )

    return DecodedHtmlResult(
        text='',
        encoding=None,
        is_decodable=False,
        truncated=truncated,
        warning='undecodable_binary_payload',
    )


def _is_boilerplate_element(tag: str, attr_map: dict[str, str]) -> bool:
    if tag in _IGNORED_TAGS:
        return True
    role = attr_map.get('role', '').strip().lower()
    if role in _IGNORED_ROLES:
        return True
    if 'hidden' in attr_map or attr_map.get('aria-hidden', '').strip().lower() == 'true':
        return True
    if tag not in ('html', 'body', 'main', 'article'):
        id_cls = f"{attr_map.get('id', '')} {attr_map.get('class', '')}".lower()
        if id_cls.strip() and any(marker in id_cls for marker in _BOILERPLATE_ATTR_MARKERS):
            return True
    return False


def _is_noise_chunk(chunk: str) -> bool:
    cleaned = normalize_unicode_and_digits(chunk)
    if not cleaned:
        return True
    low = cleaned.lower()
    if low in _CHROME_EXACT_TEXT:
        return True
    if _RAW_URL_RE.match(cleaned):
        return True
    if _BOOL_LITERAL_RE.match(cleaned):
        return True
    if _CSS_TOKEN_RE.match(cleaned):
        return True
    return False


def _join_clean_chunks(chunks: list[str]) -> str:
    kept: list[str] = []
    for raw_chunk in chunks:
        stripped = _INLINE_RAW_URL_RE.sub(' ', raw_chunk)
        norm_chunk = normalize_unicode_and_digits(stripped)
        if not norm_chunk or _is_noise_chunk(norm_chunk):
            continue
        kept.append(norm_chunk)
    return normalize_unicode_and_digits(' '.join(kept))


class _HtmlArticleParser(HTMLParser):
    # Prevent Python 3.14+ RCDATA ('title') mode from swallowing body markup when
    # crawled HTML omits </title>, preserving unclosed-title recovery across runtimes.
    RCDATA_CONTENT_ELEMENTS = ('textarea',)
    _TITLE_TERMINATING_START_TAGS = frozenset({
        'head',
        'meta',
        'link',
        'style',
        'script',
        'body',
        'main',
        'article',
        'section',
        'div',
        'p',
        'h1',
        'h2',
        'h3',
        'h4',
        'h5',
        'h6',
        'ul',
        'ol',
        'table',
        'header',
        'footer',
        'aside',
        'nav',
    })

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._tag_stack: list[tuple[str, bool, bool, bool]] = []
        self._ignore_depth = 0
        self._main_depth = 0
        self._byline_depth = 0
        self._in_title = False
        self._in_json_ld = False
        self._in_time = False
        self._in_anchor = False
        self._anchor_parts: list[str] = []
        self._byline_parts: list[str] = []
        self._title_parts: list[str] = []
        self._current_chunk: list[str] = []
        self._current_main_chunk: list[str] = []
        self._body_chunks: list[str] = []
        self._main_chunks: list[str] = []
        self._json_ld_blocks: list[str] = []
        self._current_json_ld: list[str] = []
        self.meta_tags: dict[str, str] = {}
        self.meta_tag_lists: dict[str, list[str]] = {}
        self.canonical_links: list[str] = []
        self.byline_authors: list[str] = []
        self.semantic_time_datetimes: list[str] = []
        self.time_datetimes: list[str] = []
        self.links: list[str] = []

    def _flush_chunks(self) -> None:
        if self._current_chunk:
            text = ''.join(self._current_chunk).strip()
            if text:
                self._body_chunks.append(text)
            self._current_chunk = []
        if self._current_main_chunk:
            main_text = ''.join(self._current_main_chunk).strip()
            if main_text:
                self._main_chunks.append(main_text)
            self._current_main_chunk = []

    def _in_non_article_chrome(self) -> bool:
        return any(tag in _TIME_IGNORED_ANCESTORS for tag, _, _, _ in self._tag_stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or '') for k, v in attrs}

        if self._in_title and tag in self._TITLE_TERMINATING_START_TAGS:
            self._in_title = False

        if tag == 'script' and attr_map.get('type', '').lower() == 'application/ld+json':
            self._in_json_ld = True
            self._current_json_ld = []
            if tag not in _VOID_TAGS:
                self._ignore_depth += 1
                self._tag_stack.append((tag, True, False, False))
            return

        starts_ignore = _is_boilerplate_element(tag, attr_map)

        if tag == 'title':
            self._in_title = True
        elif tag == 'link':
            rel_tokens = attr_map.get('rel', '').lower().split()
            if 'canonical' in rel_tokens:
                href = attr_map.get('href', '').strip()
                if href:
                    self.canonical_links.append(href)
        elif tag == 'meta':
            key = (
                attr_map.get('property')
                or attr_map.get('name')
                or attr_map.get('itemprop')
                or ''
            ).strip().lower()
            content = attr_map.get('content', '').strip()
            if key and content:
                if key not in self.meta_tags:
                    self.meta_tags[key] = content
                self.meta_tag_lists.setdefault(key, []).append(content)
        elif tag == 'time':
            self._in_time = True
            dt = attr_map.get('datetime', '').strip()
            if (
                dt
                and not self._in_non_article_chrome()
                and 'hidden' not in attr_map
                and attr_map.get('aria-hidden', '').lower() != 'true'
            ):
                itemprop = attr_map.get('itemprop', '').strip().lower()
                cls_val = attr_map.get('class', '').strip().lower()
                is_semantic_pub = (
                    'pubdate' in attr_map
                    or itemprop in ('datepublished', 'datecreated')
                    or 'published' in cls_val
                    or self._main_depth > 0
                )
                if is_semantic_pub:
                    self.semantic_time_datetimes.append(dt)
                elif self._ignore_depth == 0:
                    self.time_datetimes.append(dt)
        elif tag == 'a':
            href = attr_map.get('href', '').strip()
            if (
                href
                and not href.lower().startswith(_NON_NAV_HREF_PREFIXES)
                and self._ignore_depth == 0
                and not starts_ignore
            ):
                self.links.append(urljoin(self.base_url, href))

        if tag in _VOID_TAGS:
            if self._ignore_depth == 0 and tag in _BLOCK_TAGS:
                self._flush_chunks()
            return

        starts_main = (not starts_ignore) and self._ignore_depth == 0 and tag in ('main', 'article')
        rel_tokens = attr_map.get('rel', '').lower().split()
        itemprop_val = attr_map.get('itemprop', '').strip().lower()
        starts_byline = (
            (not starts_ignore)
            and self._ignore_depth == 0
            and self._byline_depth == 0
            and not self._in_non_article_chrome()
            and (('author' in rel_tokens) or itemprop_val == 'author')
        )

        if self._ignore_depth == 0 and tag in _BLOCK_TAGS:
            self._flush_chunks()

        if starts_ignore:
            self._ignore_depth += 1
        if starts_main:
            self._main_depth += 1
        if starts_byline:
            self._byline_depth = 1
            self._byline_parts = []
        elif self._byline_depth > 0:
            self._byline_depth += 1

        self._tag_stack.append((tag, starts_ignore, starts_main, starts_byline))

        if tag == 'a' and self._ignore_depth == 0:
            self._in_anchor = True
            self._anchor_parts = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == 'script' and self._in_json_ld:
            self._in_json_ld = False
            self._json_ld_blocks.append(''.join(self._current_json_ld))
            self._current_json_ld = []

        if tag in ('title', 'head'):
            self._in_title = False
        elif tag == 'time':
            self._in_time = False
        elif tag == 'a' and self._in_anchor:
            self._in_anchor = False
            anchor_text = ''.join(self._anchor_parts).strip()
            self._anchor_parts = []
            if anchor_text and not _RAW_URL_RE.match(anchor_text) and not _is_noise_chunk(anchor_text):
                self._current_chunk.append(f' {anchor_text} ')
                if self._main_depth > 0:
                    self._current_main_chunk.append(f' {anchor_text} ')

        if tag in _VOID_TAGS:
            return

        if self._ignore_depth == 0 and tag in _BLOCK_TAGS:
            self._flush_chunks()

        for idx in range(len(self._tag_stack) - 1, -1, -1):
            if self._tag_stack[idx][0] == tag:
                while len(self._tag_stack) > idx:
                    _, dec_ignore, dec_main, started_byline = self._tag_stack.pop()
                    if dec_ignore and self._ignore_depth > 0:
                        self._ignore_depth -= 1
                    if dec_main and self._main_depth > 0:
                        self._main_depth -= 1
                    if started_byline:
                        byline_text = ' '.join(''.join(self._byline_parts).split()).strip()
                        if byline_text:
                            self.byline_authors.append(byline_text)
                        self._byline_depth = 0
                        self._byline_parts = []
                    elif self._byline_depth > 0:
                        self._byline_depth -= 1
                break

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._current_json_ld.append(data)
            return
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._ignore_depth > 0:
            return
        if self._byline_depth > 0:
            self._byline_parts.append(data)
        if self._in_anchor:
            self._anchor_parts.append(data)
            return
        self._current_chunk.append(data)
        if self._main_depth > 0:
            self._current_main_chunk.append(data)

    def close(self) -> None:
        super().close()
        self._flush_chunks()


def _parse_verified_iso_date(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = raw.strip()
    max_year = datetime.now(timezone.utc).year + 1
    m = _ISO_DATE_RE.search(cleaned)
    if m:
        try:
            year = int(m.group(1))
            if MIN_PLAUSIBLE_PUB_YEAR <= year <= max_year:
                dt = datetime(year, int(m.group(2)), int(m.group(3)))
                return dt.strftime('%Y-%m-%d')
        except ValueError:
            pass
    try:
        dt = parsedate_to_datetime(cleaned)
        if MIN_PLAUSIBLE_PUB_YEAR <= dt.year <= max_year:
            return dt.strftime('%Y-%m-%d')
    except (TypeError, ValueError):
        return None
    return None


def _collect_json_ld_objects(node: object, out: list[dict[str, object]], depth: int = 0) -> None:
    if depth > 6 or len(out) >= 100:
        return
    if isinstance(node, list):
        for item in node:
            _collect_json_ld_objects(item, out, depth + 1)
    elif isinstance(node, dict):
        out.append(node)
        graph = node.get('@graph')
        if graph is not None:
            _collect_json_ld_objects(graph, out, depth + 1)
        main_entity = node.get('mainEntity')
        if main_entity is not None:
            _collect_json_ld_objects(main_entity, out, depth + 1)


def _parse_json_ld_objects(blocks: list[str]) -> list[dict[str, object]]:
    objects: list[dict[str, object]] = []
    for block in blocks:
        try:
            parsed = json.loads(block)
        except json.JSONDecodeError:
            continue
        _collect_json_ld_objects(parsed, objects)
    return objects


def _extract_json_ld_date(objects: list[dict[str, object]]) -> Optional[str]:
    # Strictly prefer explicit publication/creation dates; never fall back to dateModified
    for key in ('datePublished', 'dateCreated'):
        valid_pairs: list[tuple[str, str]] = []
        for item in objects:
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                iso = _parse_verified_iso_date(val.strip())
                if iso:
                    valid_pairs.append((iso, val.strip()))
        distinct_dates = {iso for iso, _ in valid_pairs}
        if len(distinct_dates) == 1:
            return valid_pairs[0][1]
        if len(distinct_dates) > 1:
            return None
    return None


def _extract_publication_date(
    parser: _HtmlArticleParser,
    json_ld_objects: list[dict[str, object]],
) -> tuple[Optional[str], Optional[str], Optional[PublicationDateSource]]:
    for meta_key in (
        'article:published_time',
        'og:published_time',
        'citation_publication_date',
        'citation_date',
        'dc.date.issued',
        'dcterms.issued',
        'dcterms.created',
        'pubdate',
        'publishdate',
        'parsely-pub-date',
        'sailthru.date',
        'datepublished',
        'dc.date',
        'date',
    ):
        raw_values = parser.meta_tag_lists.get(meta_key) or []
        valid_pairs: list[tuple[str, str]] = []
        for raw in raw_values:
            iso = _parse_verified_iso_date(raw)
            if iso:
                valid_pairs.append((iso, raw))
        distinct_dates = {iso for iso, _ in valid_pairs}
        if len(distinct_dates) == 1:
            return valid_pairs[0][0], valid_pairs[0][1], 'meta_tag'
        if len(distinct_dates) > 1:
            return None, None, None

    json_ld_raw = _extract_json_ld_date(json_ld_objects)
    if json_ld_raw:
        iso = _parse_verified_iso_date(json_ld_raw)
        if iso:
            return iso, json_ld_raw, 'json_ld'

    semantic_valid = [
        (iso, dt_raw)
        for dt_raw in parser.semantic_time_datetimes
        if (iso := _parse_verified_iso_date(dt_raw)) is not None
    ]
    if len({iso for iso, _ in semantic_valid}) == 1:
        return semantic_valid[0][0], semantic_valid[0][1], 'html_time'
    if len({iso for iso, _ in semantic_valid}) > 1:
        return None, None, None

    body_valid = [
        (iso, dt_raw)
        for dt_raw in parser.time_datetimes
        if (iso := _parse_verified_iso_date(dt_raw)) is not None
    ]
    if len({iso for iso, _ in body_valid}) == 1:
        return body_valid[0][0], body_valid[0][1], 'html_time'

    return None, None, None


def _extract_canonical_url(
    candidates: list[str],
    fetched_url: str,
) -> tuple[Optional[str], CanonicalUrlStatus, Optional[CanonicalUrlSource]]:
    if not candidates:
        return None, 'absent', None

    fetched_host = normalize_domain_host(urlparse(fetched_url).hostname or '')
    valid_same_domain: list[str] = []
    saw_cross_domain = False
    saw_unsafe = False
    saw_invalid = False

    for raw_href in candidates:
        trimmed = raw_href.strip()
        if not trimmed or len(trimmed) > MAX_CANONICAL_URL_CHARS:
            saw_invalid = True
            continue
        if trimmed.lower().startswith(_NON_NAV_HREF_PREFIXES):
            saw_unsafe = True
            continue

        resolved = urljoin(fetched_url, trimmed)
        if len(resolved) > MAX_CANONICAL_URL_CHARS:
            saw_invalid = True
            continue
        ok, _reason = validate_public_http_url(resolved)
        if not ok:
            saw_unsafe = True
            continue

        cand_canon = canonicalize_url(resolved)
        cand_host = normalize_domain_host(urlparse(cand_canon).hostname or '')
        if not cand_host or cand_host != fetched_host:
            saw_cross_domain = True
            continue
        valid_same_domain.append(cand_canon)

    if saw_unsafe:
        return None, 'rejected_unsafe', None
    if saw_cross_domain:
        return None, 'rejected_cross_domain', None
    if saw_invalid and not valid_same_domain:
        return None, 'rejected_invalid', None

    unique_valid = list(dict.fromkeys(valid_same_domain))
    if not unique_valid:
        return None, 'rejected_invalid', None
    if len(unique_valid) > 1 or (saw_invalid and valid_same_domain):
        return None, 'rejected_conflicting', None

    return unique_valid[0], 'accepted', 'link_canonical'


def normalize_and_validate_doi(raw: Optional[str]) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = unicodedata.normalize('NFKC', raw).strip()
    cleaned = _DOI_URL_PREFIX_RE.sub('', cleaned).strip()
    cleaned = cleaned.rstrip('.,;)]')
    if not cleaned or len(cleaned) > MAX_DOI_CHARS:
        return None
    if not _DOI_CORE_RE.match(cleaned):
        return None
    _, suffix = cleaned.split('/', 1)
    if not _DOI_SUFFIX_ALNUM_RE.search(suffix.lower()):
        return None
    return cleaned.lower()


def _extract_doi_from_json_ld(objects: list[dict[str, object]]) -> Optional[str]:
    for obj in objects:
        direct_doi = obj.get('doi')
        if isinstance(direct_doi, str):
            norm = normalize_and_validate_doi(direct_doi)
            if norm:
                return norm

        ident = obj.get('identifier')
        ident_items = ident if isinstance(ident, list) else [ident]
        for entry in ident_items:
            if isinstance(entry, str):
                norm = normalize_and_validate_doi(entry)
                if norm:
                    return norm
            elif isinstance(entry, dict):
                prop_id = str(entry.get('propertyID') or '').strip().lower()
                val = entry.get('value') or entry.get('@id') or entry.get('url')
                if isinstance(val, str) and (not prop_id or 'doi' in prop_id):
                    norm = normalize_and_validate_doi(val)
                    if norm:
                        return norm

        same_as = obj.get('sameAs')
        same_items = same_as if isinstance(same_as, list) else [same_as]
        for entry in same_items:
            if isinstance(entry, str) and 'doi.org/' in entry.lower():
                norm = normalize_and_validate_doi(entry)
                if norm:
                    return norm
    return None


def _extract_doi(
    parser: _HtmlArticleParser,
    json_ld_objects: list[dict[str, object]],
) -> tuple[Optional[str], Optional[DoiSource]]:
    for val in parser.meta_tag_lists.get('citation_doi', []):
        norm = normalize_and_validate_doi(val)
        if norm:
            return norm, 'citation_meta'

    for key in ('prism.doi', 'doi', 'bepress_citation_doi', 'dc.identifier.doi', 'dc.identifier', 'dcterms.identifier'):
        for val in parser.meta_tag_lists.get(key, []):
            norm = normalize_and_validate_doi(val)
            if norm:
                return norm, 'meta_tag'

    json_ld_doi = _extract_doi_from_json_ld(json_ld_objects)
    if json_ld_doi:
        return json_ld_doi, 'json_ld'

    return None, None


def _json_ld_type_tokens(node: dict[str, object]) -> set[str]:
    raw_type = node.get('@type')
    if isinstance(raw_type, str):
        return {raw_type.strip().lower()}
    if isinstance(raw_type, list):
        return {str(t).strip().lower() for t in raw_type if isinstance(t, str)}
    return set()


def _is_non_person_json_ld_author(node: dict[str, object]) -> bool:
    types = _json_ld_type_tokens(node)
    if not types:
        return False
    if 'person' in types:
        return False
    return any(
        'organization' in t or t in ('corporation', 'publisher', 'brand')
        for t in types
    )


def _clean_author_name(
    raw: Optional[str],
    domain_host: str,
    rejected_org_names: set[str],
) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = unicodedata.normalize('NFC', raw).strip()
    cleaned = re.sub(r'\s+', ' ', cleaned)
    cleaned = _AUTHOR_PREFIX_RE.sub('', cleaned).strip(' \t\r\n,;:-')
    if len(cleaned) < 2 or len(cleaned) > MAX_AUTHOR_NAME_CHARS:
        return None
    if _BYLINE_NON_NAME_RE.search(cleaned):
        return None
    if _BOOL_LITERAL_RE.match(cleaned) or _CSS_TOKEN_RE.match(cleaned):
        return None

    low = cleaned.lower()
    if low in _GENERIC_AUTHOR_EXACT:
        return None
    if domain_host and (low == domain_host or low == domain_host.split('.')[0]):
        return None
    if low in rejected_org_names:
        return None
    if _ORG_AUTHOR_RE.search(cleaned):
        return None
    return cleaned


def _dedupe_cleaned_authors(
    raw_names: list[str],
    domain_host: str,
    rejected_org_names: set[str],
) -> list[str]:
    out: list[str] = []
    seen_lower: set[str] = set()
    for raw in raw_names:
        cleaned = _clean_author_name(raw, domain_host, rejected_org_names)
        if not cleaned:
            continue
        low = cleaned.lower()
        if low in seen_lower:
            continue
        seen_lower.add(low)
        out.append(cleaned)
        if len(out) >= MAX_AUTHORS_PER_DOC:
            break
    return out


def _extract_json_ld_raw_authors(objects: list[dict[str, object]]) -> tuple[list[str], set[str]]:
    raw_authors: list[str] = []
    publisher_names: set[str] = set()
    for obj in objects:
        pub = obj.get('publisher')
        pub_items = pub if isinstance(pub, list) else [pub]
        for p in pub_items:
            if isinstance(p, dict) and isinstance(p.get('name'), str):
                publisher_names.add(p['name'].strip().lower())
            elif isinstance(p, str) and p.strip():
                publisher_names.add(p.strip().lower())

        types = _json_ld_type_tokens(obj)
        if any('organization' in t for t in types) and isinstance(obj.get('name'), str):
            publisher_names.add(obj['name'].strip().lower())

        for key in ('author', 'creator'):
            val = obj.get(key)
            entries = val if isinstance(val, list) else [val]
            for entry in entries:
                if isinstance(entry, str):
                    raw_authors.append(entry)
                elif isinstance(entry, dict):
                    if _is_non_person_json_ld_author(entry):
                        if isinstance(entry.get('name'), str):
                            publisher_names.add(entry['name'].strip().lower())
                        continue
                    name = entry.get('name')
                    if isinstance(name, str):
                        raw_authors.append(name)
                    else:
                        given = entry.get('givenName')
                        family = entry.get('familyName')
                        if isinstance(given, str) and isinstance(family, str):
                            raw_authors.append(f'{given} {family}')
    return raw_authors, publisher_names


def _extract_authors(
    parser: _HtmlArticleParser,
    json_ld_objects: list[dict[str, object]],
    page_url: str,
) -> tuple[list[str], Optional[AuthorSource]]:
    domain_host = normalize_domain_host(urlparse(page_url).hostname or '')
    rejected_org_names: set[str] = set()
    for org_key in ('og:site_name', 'application-name', 'publisher', 'dc.publisher', 'citation_publisher'):
        for v in parser.meta_tag_lists.get(org_key, []):
            if v.strip():
                rejected_org_names.add(v.strip().lower())

    json_ld_raw, json_ld_pubs = _extract_json_ld_raw_authors(json_ld_objects)
    rejected_org_names.update(json_ld_pubs)

    cleaned_json_ld = _dedupe_cleaned_authors(json_ld_raw, domain_host, rejected_org_names)
    if cleaned_json_ld:
        return cleaned_json_ld, 'json_ld'

    citation_raw = parser.meta_tag_lists.get('citation_author', [])
    cleaned_citation = _dedupe_cleaned_authors(citation_raw, domain_host, rejected_org_names)
    if cleaned_citation:
        return cleaned_citation, 'citation_meta'

    meta_raw: list[str] = []
    for key in ('author', 'parsely-author', 'article:author', 'dc.creator', 'dcterms.creator'):
        meta_raw.extend(parser.meta_tag_lists.get(key, []))
    cleaned_meta = _dedupe_cleaned_authors(meta_raw, domain_host, rejected_org_names)
    if cleaned_meta:
        return cleaned_meta, 'meta_tag'

    cleaned_byline = _dedupe_cleaned_authors(parser.byline_authors, domain_host, rejected_org_names)
    if cleaned_byline:
        return cleaned_byline, 'html_byline'

    return [], None


def extract_html_page(
    html_bytes: bytes,
    page_url: str,
    headers: Optional[Mapping[str, str]] = None,
) -> ExtractedPage:
    """
    Extract clean title, bounded main/article text (<=25,000 chars), separated excerpt (<=1,000 chars),
    metadata-backed publication date (distinct from HTTP Last-Modified), safe same-domain canonical URL,
    trustworthy authors, validated DOI, robots directives, and links.
    """
    normalized_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    resource_last_mod = (normalized_headers.get('last-modified') or '').strip() or None
    decoded = decode_html_bytes(html_bytes, normalized_headers)

    if not decoded.is_decodable:
        return ExtractedPage(
            title=page_url,
            excerpt='',
            extracted_text='',
            publication_date=None,
            publication_date_raw=None,
            publication_date_source=None,
            meta_robots=None,
            discovered_links=[],
            resource_last_modified=resource_last_mod,
            canonical_url=None,
            canonical_url_status='absent',
            canonical_url_source=None,
            fetched_url=page_url,
            authors=[],
            author_source=None,
            doi=None,
            doi_source=None,
            encoding_used=decoded.encoding,
            encoding_warning=decoded.warning,
            is_decodable=False,
            truncated=decoded.truncated,
        )

    parser = _HtmlArticleParser(page_url)
    parser.feed(decoded.text)
    parser.close()

    raw_title = (
        parser.meta_tags.get('og:title')
        or ''.join(parser._title_parts)
        or page_url
    )
    title = normalize_unicode_and_digits(raw_title)[:400] or page_url

    main_text = _join_clean_chunks(parser._main_chunks)
    body_text = _join_clean_chunks(parser._body_chunks)
    if main_text and (len(main_text) >= 60 or len(main_text) >= len(body_text)):
        chosen_body = main_text
    else:
        chosen_body = body_text or main_text or title

    bounded_body = chosen_body[:MAX_PILOT_CONTENT_CHARS]

    raw_desc = parser.meta_tags.get('description') or parser.meta_tags.get('og:description') or ''
    excerpt_source = normalize_unicode_and_digits(raw_desc) or bounded_body
    excerpt = excerpt_source[:MAX_PUBLIC_EXCERPT_CHARS]

    json_ld_objects = _parse_json_ld_objects(parser._json_ld_blocks)
    pub_date, pub_raw, pub_source = _extract_publication_date(parser, json_ld_objects)
    canon_url, canon_status, canon_source = _extract_canonical_url(parser.canonical_links, page_url)
    authors, author_source = _extract_authors(parser, json_ld_objects, page_url)
    doi, doi_source = _extract_doi(parser, json_ld_objects)

    return ExtractedPage(
        title=title,
        excerpt=excerpt,
        extracted_text=bounded_body,
        publication_date=pub_date,
        publication_date_raw=pub_raw,
        publication_date_source=pub_source,
        meta_robots=parser.meta_tags.get('robots'),
        discovered_links=parser.links,
        resource_last_modified=resource_last_mod,
        canonical_url=canon_url,
        canonical_url_status=canon_status,
        canonical_url_source=canon_source,
        fetched_url=page_url,
        authors=authors,
        author_source=author_source,
        doi=doi,
        doi_source=doi_source,
        encoding_used=decoded.encoding,
        encoding_warning=decoded.warning,
        is_decodable=True,
        truncated=decoded.truncated,
    )

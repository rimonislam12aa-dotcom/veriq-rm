from __future__ import annotations

import re
import unicodedata

from crawler.models import DocumentLanguage

_BANGLA_DIGITS = str.maketrans('০১২৩৪৫৬৭৮৯', '0123456789')
_BANGLA_CHAR_RE = re.compile(r'[\u0980-\u09FF]')
_LATIN_CHAR_RE = re.compile(r'[A-Za-z]')
_TOKEN_SPLIT_RE = re.compile(r'[\s\-_/.,;:!?()\[\]{}"\'“”‘’।|]+')
_BANGLA_SUFFIX_RE = re.compile(
    r'(গুলোর|গুলির|সমূহের|সমূহ|গুলো|গুলি|দের|ের|তে|য়ে|কে|র|য়|ে)$'
)


def normalize_unicode_and_digits(text: str) -> str:
    """Normalize Unicode NFC, strip ZWJ/ZWNJ, map Bangla digits to ASCII, and collapse spaces."""
    if not text:
        return ''
    nfc = unicodedata.normalize('NFC', text)
    no_zw = nfc.replace('\u200c', '').replace('\u200d', '')
    digits = no_zw.translate(_BANGLA_DIGITS)
    return re.sub(r'\s+', ' ', digits).strip()


def stem_bilingual_token(token: str) -> str:
    """Conservatively normalize Bangla and English inflections for indexing."""
    if not token:
        return ''
    if _BANGLA_CHAR_RE.search(token):
        if len(token) <= 2:
            return token
        stemmed = _BANGLA_SUFFIX_RE.sub('', token)
        return stemmed if len(stemmed) >= 2 else token

    low = token.lower()
    if len(low) <= 4:
        return low
    if low.endswith('ies') and len(low) > 5:
        return low[:-3] + 'y'
    if low.endswith('ing') and len(low) > 6:
        return low[:-3]
    if low.endswith('ed') and len(low) > 5:
        return low[:-2]
    if low.endswith('es') and len(low) > 5:
        return low[:-2]
    if low.endswith('s') and not low.endswith('ss') and len(low) > 4:
        return low[:-1]
    return low


def normalize_for_search(text: str) -> str:
    """Produce normalized Bangla/English search text suitable for PostgreSQL 'simple' & SQLite FTS5."""
    cleaned = normalize_unicode_and_digits(text).lower()
    raw_tokens = [t.strip() for t in _TOKEN_SPLIT_RE.split(cleaned) if t.strip()]
    normalized_tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) == 1 and not tok.isdigit():
            continue
        normalized_tokens.append(stem_bilingual_token(tok))
    return ' '.join(normalized_tokens)


_URL_RE = re.compile(r'https?://\S+', re.IGNORECASE)
_DOMAIN_TOKEN_RE = re.compile(r'\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b', re.IGNORECASE)


def detect_document_language(text: str) -> DocumentLanguage:
    prose = _URL_RE.sub(' ', text or '')
    prose = _DOMAIN_TOKEN_RE.sub(' ', prose)
    bn_total = len(_BANGLA_CHAR_RE.findall(prose))
    en_total = len(_LATIN_CHAR_RE.findall(prose))
    if bn_total == 0 and en_total == 0:
        return 'en'

    lead = prose[:2500]
    bn_lead = len(_BANGLA_CHAR_RE.findall(lead))
    en_lead = len(_LATIN_CHAR_RE.findall(lead))
    lead_min = min(bn_lead, en_lead)
    lead_max = max(bn_lead, en_lead)

    if bn_lead > 0 and en_lead > 0:
        lead_ratio = lead_min / lead_max
        if lead_ratio >= 0.30 and lead_min >= 40:
            return 'mixed'
        if bn_lead >= en_lead * 2:
            return 'bn'
        if en_lead >= bn_lead * 2:
            return 'en'

    if bn_total > 0 and en_total > 0:
        min_total = min(bn_total, en_total)
        total_ratio = min_total / max(bn_total, en_total)
        if total_ratio >= 0.30 and min_total >= 40 and lead_min >= 40:
            return 'mixed'

    if bn_total > en_total:
        return 'bn'
    return 'en'


def count_words(text: str) -> int:
    return len([t for t in _TOKEN_SPLIT_RE.split(text.strip()) if t])

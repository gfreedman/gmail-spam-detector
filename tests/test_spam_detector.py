#!/usr/bin/env python3
"""
Test suite for the Apps Script source (the .gs files listed in sources.json).

Validates the spam detection engine against real-world .eml samples and ensures
the deployed Google Apps Script only calls methods that actually exist on the
Gmail Advanced Service API.

Seven test phases run in order:
    0. Parser self-tests — unit-test the JS→Python regex extractor
    1. Gmail API method validation — static analysis of the .gs source
    2. Spam detection — every .eml in spam_examples/ must be flagged
    3. Scam detection — every .eml in scam_examples/ must be flagged
    4. Ham verification — every .eml in ham_examples/ must NOT be flagged
    5. Edge cases — robustness against malformed/boundary/pathological inputs
    6. Performance — informational P50/P95/P99 timing (not pass/fail)

Exit codes:
    0 — all tests passed
    1 — one or more tests failed (CI will block deploy)
"""

import json
import os
import html as _html
import re
import subprocess
import sys
import tempfile
import time
import email
from email import policy
from email.header import decode_header
from email.parser import HeaderParser
import unicodedata
import urllib.parse
from pathlib import Path
from typing import NamedTuple


# =============================================================================
# Apps Script Pattern Loader
#
# Option B: single source of truth. All detection constants (regex patterns,
# domain lists, numeric limits) are extracted directly from the .gs source at
# import time. The test never re-defines a pattern — if a pattern changes in
# the source, the test automatically picks it up on the next run.
#
# JS → Python conversion notes:
#   - /pattern/i  → re.compile(r'pattern', re.IGNORECASE)
#   - /pattern/   → re.compile(r'pattern')
#   - \\uD835      → [\U0001D400-\U0001D7FF]  (see _js_pattern_to_python)
#   - All other JS regex syntax used in this codebase is directly compatible
#     with Python's re module.
#
# FORMATTING CONTRACT (enforced at import time):
#   - Every constant must be declared as:  const NAME = Object.freeze([
#   - Each regex must be on its own line:  /pattern/flags,
#   - Violation causes an import-time ValueError with a diagnostic message.
#   - _extract_bracket_content uses a state machine (not string search) so
#     regex character classes like /[a-z]/ and comments are handled correctly.
# =============================================================================

def _parse_js_regex_literal(line):
    """
    Parse a single JS regex literal /pattern/flags from a source line.

    The tricky part: a regex like /foo\\/bar/i has an escaped slash inside the
    pattern. Naively splitting on '/' breaks here — we'd get ['', 'foo\\', 'bar', 'i'].
    The regex below handles backslash escapes so it correctly finds the CLOSING /.

    Args:
        line: One line of JavaScript source code.

    Returns:
        (pattern_str, flags_str) if line contains a regex literal, or None if not
        (e.g. comment lines '// ...', blank lines, or closing brackets ']);').
    """
    line = line.strip()
    if not line or line.startswith('//'):
        return None
    # Match /pattern/flags — handles escaped slashes inside the pattern (\/)
    m = re.match(r'^/((?:[^/\\]|\\.)*)/([gimsuy]*)', line)
    return (m.group(1), m.group(2)) if m else None


def _js_flags_to_python(js_flags):
    """
    Convert a JS regex flag string ('i', 'im', etc.) to a Python re flags int.

    Supported flags (directly translatable):
        i → re.IGNORECASE
        m → re.MULTILINE
        s → re.DOTALL

    Raises ValueError on JS-only flags (g, u, y) — they either have no Python
    equivalent or change semantics in ways the test doesn't account for.
    Raises ValueError on unrecognized flags (typos, future JS additions).
    """
    _SUPPORTED = {'i': re.IGNORECASE, 'm': re.MULTILINE, 's': re.DOTALL}
    _JS_ONLY   = set('guy')   # global, Unicode mode, sticky — no Python equivalent

    unknown = set(js_flags) - set(_SUPPORTED) - _JS_ONLY
    if unknown:
        raise ValueError(f'Unrecognized JS regex flags: {unknown!r}')
    unsupported = set(js_flags) & _JS_ONLY
    if unsupported:
        raise ValueError(
            f'JS-only regex flag(s) {unsupported!r} cannot be mapped to Python re. '
            f'Add explicit handling in _js_pattern_to_python() for this case.'
        )

    flags = 0
    for flag, py_flag in _SUPPORTED.items():
        if flag in js_flags:
            flags |= py_flag
    return flags


def _js_pattern_to_python(js_pattern):
    """
    Convert a JS regex pattern string to a Python-compatible one.

    Almost all JS regex syntax works unchanged in Python. ONE exception: fancy
    Unicode characters like "𝗔𝗺𝗮𝘇𝗼𝗻" (bold math font used in spam subjects).

    Background: JavaScript stores strings as UTF-16 (16-bit code units). Characters
    above U+FFFF — like the bold math block U+1D400–U+1DFFF — need TWO 16-bit
    "surrogate" units to encode. \\uD835 is the HIGH surrogate shared by the entire
    bold math block, so the JS pattern /\\uD835/ matches any bold math character.

    Python 3 uses full Unicode codepoints natively, so we convert \\uD835 to the
    actual character range [\\U0001D400-\\U0001D7FF] instead.

    All other JS regex features used in this codebase (\\b, \\d, \\s, |, {n,m},
    character classes, flags i/m/s) work identically in Python's re module.
    """
    return js_pattern.replace(r'\uD835', r'[\U0001D400-\U0001D7FF]')


def _extract_bracket_content(source, marker):
    """
    Find `marker` in source and return the content between the outer [ and its
    matching ].

    Why a state machine instead of simple bracket-counting?
    A naive counter (depth++ on '[', depth-- on ']') breaks on patterns like:
        /[a-z]+/,   ← the '[' here is inside a regex, NOT opening a nested array
    The naive counter increments depth, then can't find the matching ']', and
    either returns truncated content or raises an error.

    Solution: track context. A '[' only counts toward depth when we're NOT inside
    a regex literal, string literal, or comment. The state machine skips over:
        - Line comments   //...
        - Block comments  /* ... */
        - String literals '...' and "..."
        - Regex literals  /pattern/flags  (including character classes /[a-z]/)
    """
    start = source.find(marker)
    if start == -1:
        raise ValueError(
            f'Marker not found in the Apps Script source: {marker!r}\n'
            f'Expected:  const NAME = Object.freeze([\n'
            f'Check the constant name is spelled correctly.'
        )
    bracket_start = source.index('[', start)
    i = bracket_start
    depth = 0

    while i < len(source):
        c = source[i]

        # ── Skip line comment (//) ──────────────────────────────────────────
        if c == '/' and i + 1 < len(source) and source[i + 1] == '/':
            newline = source.find('\n', i)
            i = newline + 1 if newline != -1 else len(source)
            continue

        # ── Skip block comment (/* ... */) ─────────────────────────────────
        if c == '/' and i + 1 < len(source) and source[i + 1] == '*':
            end = source.find('*/', i + 2)
            i = end + 2 if end != -1 else len(source)
            continue

        # ── Skip string literal ('...' or "...") ───────────────────────────
        if c in ('"', "'"):
            quote = c
            i += 1
            while i < len(source):
                if source[i] == '\\':
                    i += 2          # Skip escaped character (e.g. \', \")
                    continue
                if source[i] == quote:
                    break
                i += 1
            i += 1                  # Move past the closing quote
            continue

        # ── Skip regex literal (/pattern/flags) ────────────────────────────
        # Inside Object.freeze([...]) arrays `/` is always a regex literal —
        # division never appears here. (Comments handled above come first.)
        if c == '/':
            i += 1
            while i < len(source):
                if source[i] == '\\':
                    i += 2          # Skip escaped character (e.g. \/, \[)
                    continue
                if source[i] == '[':
                    # Regex character class — skip to its closing ]
                    # (] inside [] is NOT an array bracket; track it separately)
                    i += 1
                    while i < len(source):
                        if source[i] == '\\':
                            i += 2
                            continue
                        if source[i] == ']':
                            break
                        i += 1
                    i += 1
                    continue
                if source[i] == '/':
                    break
                i += 1
            i += 1                  # Past closing /
            while i < len(source) and source[i] in 'gimsuy':
                i += 1              # Skip flags (i, g, m, s, u, y)
            continue

        # ── Track bracket depth (only reaches here for bare [ and ]) ───────
        if c == '[':
            depth += 1
        elif c == ']':
            depth -= 1
            if depth == 0:
                return source[bracket_start + 1:i]

        i += 1

    line_num = source[:bracket_start].count('\n') + 1
    raise ValueError(f'Unmatched [ at line {line_num} after marker: {marker!r}')


def _extract_brace_content(source, marker):
    """Like _extract_bracket_content but for { }."""
    start = source.find(marker)
    if start == -1:
        raise ValueError(f'Marker not found in the Apps Script source: {marker!r}')
    brace_start = source.index('{', start)
    depth = 0
    for i in range(brace_start, len(source)):
        if source[i] == '{':
            depth += 1
        elif source[i] == '}':
            depth -= 1
            if depth == 0:
                return source[brace_start + 1:i]
    raise ValueError(f'Unmatched {{ after marker: {marker!r}')


def _load_regex_array(source, const_name):
    """Extract a JS Object.freeze([...]) regex array and compile to Python."""
    content = _extract_bracket_content(source, f'const {const_name} = Object.freeze([')
    patterns = []
    for line in content.splitlines():
        parsed = _parse_js_regex_literal(line)
        if parsed:
            js_pat, js_flags = parsed
            patterns.append(
                re.compile(_js_pattern_to_python(js_pat), _js_flags_to_python(js_flags))
            )

    # Cross-check: every non-comment line starting with / should yield one pattern.
    # A mismatch means the parser silently skipped something — fail loudly so the
    # bug is diagnosed as "parser problem" not "detection problem".
    expected = sum(
        1 for line in content.splitlines()
        if line.strip().startswith('/') and not line.strip().startswith('//')
    )
    if len(patterns) != expected:
        raise ValueError(
            f'{const_name}: counted {expected} regex literal lines but compiled '
            f'{len(patterns)} patterns — parser may have truncated or skipped some'
        )

    return patterns


def _strip_js_comments(text):
    """
    Remove // and /* */ comments from JS source, leaving string literals intact.

    Required before extracting quoted strings with a regex. An apostrophe in a
    prose comment — "// Email service providers' click tracking" — otherwise
    desynchronizes quote pairing and silently corrupts every entry that
    follows. That is not hypothetical: it shipped, and the symptom was a
    46-element LINK_WRAPPER_DOMAINS containing ', ' and ' click tracking\\n  '
    instead of domains, which made the brand-CTA signal false-positive on
    legitimate SendGrid-tracked mail. The element count looked plausible, so no
    cross-check caught it.
    """
    out = []
    i, n = 0, len(text)
    quote = None
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == '\\' and i + 1 < n:      # escaped char inside string
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
        elif ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
        elif ch == '/' and i + 1 < n and text[i + 1] == '/':
            while i < n and text[i] != '\n':
                i += 1
        elif ch == '/' and i + 1 < n and text[i + 1] == '*':
            end = text.find('*/', i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return ''.join(out)


def _load_bayes_table(source):
    """Parse the generated BAYES_TABLE block out of the concatenated source:
    {token: integer weight} plus BAYES_QUARANTINE_SCORE and BAYES_TOP_K. Tokens are
    [a-z.\\-_0-9] only, so a flat regex is enough (no JS string escapes to unpick)."""
    m = re.search(r'const BAYES_TABLE = Object\.freeze\(\{(.*?)\}\);', source, re.S)
    if not m:
        raise ValueError('BAYES_TABLE block not found in the source')
    table = {k: int(v) for k, v in re.findall(r"'([a-z0-9_.\-]+)':\s*(-?\d+)", m.group(1))}
    if any(v <= 0 for v in table.values()):
        raise ValueError('BAYES_TABLE must hold positive weights only (padding resistance)')
    score = int(re.search(r'const BAYES_QUARANTINE_SCORE = (\d+);', source).group(1))
    topk = int(re.search(r'const BAYES_TOP_K = (\d+);', source).group(1))
    enabled = re.search(r'let BAYES_RULE_ENABLED = (true|false);', source).group(1) == 'true'
    if len(table) < 100:
        raise ValueError(f'BAYES_TABLE looks truncated ({len(table)} entries)')
    return {'table': table, 'threshold': score, 'top_k': topk, 'enabled': enabled}


def _load_string_array(source, const_name, allow_spaces=False):
    """
    Extract a JS Object.freeze([...]) string array as a Python list.

    `allow_spaces` is for arrays of human-language phrases rather than
    identifiers — IMPERSONATED_SUPPORT_BRANDS holds 'geek squad'. It relaxes
    only the space rule; the checks that actually detect a desynchronized
    parse stay on. See _extract_quoted_strings.
    """
    content = _extract_bracket_content(source, f'const {const_name} = Object.freeze([')
    return _extract_quoted_strings(content, const_name, allow_spaces)


def _extract_quoted_strings(content, const_name, allow_spaces=False):
    """
    Pull quoted string literals out of a JS array body, comments removed first.

    Validates entry shape. Most string arrays in the source hold domains,
    header fingerprints or hostname labels — none of which contain whitespace
    — so a whitespace-bearing entry means quote pairing has desynchronized.
    Fail loudly here rather than let a corrupted allowlist silently change
    detection behaviour.

    `allow_spaces=True` exempts arrays of natural-language phrases, but keeps
    the checks that a desync actually trips: a run-together parse swallows the
    delimiters between entries, so a newline or a comma inside a value still
    fails. Those are the symptoms; a single space is not.
    """
    values = re.findall(r"""['"]([^'"]+)['"]""", _strip_js_comments(content))

    if allow_spaces:
        bad = [v for v in values if re.search(r'[\r\n,]', v)]
        reason = 'contain a newline or comma'
    else:
        bad = [v for v in values if re.search(r'\s', v)]
        reason = 'contain whitespace'

    if bad:
        raise ValueError(
            f'{const_name}: {len(bad)} entries {reason} '
            f'(e.g. {bad[0]!r}) — quote pairing desynchronized, '
            f'likely an apostrophe or quote inside a comment'
        )
    return values


def _load_object_of_string_arrays(source, const_name):
    """
    Extract `const NAME = Object.freeze({ key: Object.freeze([...]), ... })`
    as {key: [strings]}.

    This is the shape DEFAULT_DOMAINS and BRAND_CTA_DOMAINS both use, so one
    loader serves both. Keys are discovered from the object body rather than
    hardcoded, so adding a brand in the source needs no parser change.

    Each key's array is extracted with _extract_bracket_content, whose state
    machine correctly skips regex character classes and string literals when
    tracking bracket depth.

    CONSTRAINT: the object body must contain no { or } characters.
    _extract_brace_content is a naive brace counter that does not skip strings,
    comments or regex literals, so a brace anywhere inside truncates the parse.
    Keep these objects strings-only.
    """
    body = _extract_brace_content(source, f'const {const_name} = Object.freeze({{')

    # Match on the real text rather than reconstructing a marker as
    # f'{key}: Object.freeze(['. Reconstruction assumes exactly one space and
    # breaks the moment someone aligns the values in a column — a brittleness
    # that fails at import time with a confusing "marker not found".
    result = {}
    for m in re.finditer(r'(\w+)\s*:\s*Object\.freeze\(\[', body):
        key = m.group(1)
        content = _extract_bracket_content(body, m.group(0))
        result[key] = _extract_quoted_strings(content, f'{const_name}.{key}')

    # Cross-check, same spirit as _load_regex_array's line count validation:
    # one parsed key per nested Object.freeze([ in the body. A mismatch means
    # the key regex skipped one — fail loudly as a PARSER bug rather than
    # silently under-loading detection data.
    expected = body.count('Object.freeze([')
    if len(result) != expected:
        raise ValueError(
            f'{const_name}: found {expected} nested Object.freeze([ blocks but '
            f'parsed {len(result)} keys — parser may have skipped one'
        )
    return result


def _load_single_regex(source, const_name):
    """Extract a standalone JS const NAME = /pattern/flags; and compile."""
    marker = f'const {const_name} = '
    start = source.find(marker)
    if start == -1:
        raise ValueError(f'{const_name} not found in the Apps Script source')
    line_end = source.index('\n', start)
    line = source[start + len(marker):line_end].strip()
    parsed = _parse_js_regex_literal(line)
    if not parsed:
        raise ValueError(f'Could not parse regex for {const_name}')
    js_pat, js_flags = parsed
    return re.compile(_js_pattern_to_python(js_pat), _js_flags_to_python(js_flags))


def _load_gs_constants(source):
    """
    Parse the Apps Script source and extract all detection constants used here.

    Takes the CONCATENATION of every file in sources.json, not a path: the
    deployed script may be split across several .gs files, and Apps Script
    concatenates them into one global scope before running anything. Parsing
    the same concatenation keeps this the single source of truth regardless of
    how the source is divided up.

    Called once at module load time. Returns a dict with:
        CLICKBAIT_PATTERNS, BODY_CRYPTO_PATTERNS, FEAR_PATTERNS,
        MARKETING_PATTERNS     — lists of compiled re.Pattern objects
        BULK_EMAIL_FINGERPRINTS — list of strings
        RFC2822_QUOTED_NAME    — single compiled re.Pattern
        LIMITS                 — dict of int values (maxDisplayNameLength, etc.)
        DEFAULT_DOMAINS        — dict with 'legitimate' and 'suspicious' lists
    """
    # LIMITS: extract key: integer_value pairs from the Object.freeze({}) block
    limits_content = _extract_brace_content(source, 'const LIMITS = Object.freeze({')
    limits = {
        m.group(1): int(m.group(2))
        for m in re.finditer(r'(\w+)\s*:\s*(\d+)', limits_content)
    }

    return {
        'CLICKBAIT_PATTERNS':           _load_regex_array(source, 'CLICKBAIT_PATTERNS'),
        'BODY_CRYPTO_PATTERNS':         _load_regex_array(source, 'BODY_CRYPTO_PATTERNS'),
        'BODY_FEAR_PATTERNS':           _load_regex_array(source, 'BODY_FEAR_PATTERNS'),
        'BODY_SURVEY_SCAM_PATTERNS':    _load_regex_array(source, 'BODY_SURVEY_SCAM_PATTERNS'),
        'BODY_UNICODE_PATTERNS':        _load_regex_array(source, 'BODY_UNICODE_PATTERNS'),
        'FEAR_PATTERNS':                _load_regex_array(source, 'FEAR_PATTERNS'),
        'MARKETING_PATTERNS':           _load_regex_array(source, 'MARKETING_PATTERNS'),
        'BULK_EMAIL_FINGERPRINTS':      _load_string_array(source, 'BULK_EMAIL_FINGERPRINTS'),
        'IMPERSONATION_SUBJECT_PATTERNS': _load_regex_array(source, 'IMPERSONATION_SUBJECT_PATTERNS'),
        'CLOUD_SERVICE_DOMAINS':        _load_string_array(source, 'CLOUD_SERVICE_DOMAINS'),
        'LINK_WRAPPER_DOMAINS':         _load_string_array(source, 'LINK_WRAPPER_DOMAINS'),
        'TRACKER_LABELS':               _load_string_array(source, 'TRACKER_LABELS'),
        'CTA_VERB_PATTERN':             _load_single_regex(source, 'CTA_VERB_PATTERN'),
        'RFC5322_DATE_PATTERN':         _load_single_regex(source, 'RFC5322_DATE_PATTERN'),
        'FREE_MAIL_DOMAINS':            _load_string_array(source, 'FREE_MAIL_DOMAINS'),
        'THROWAWAY_TENANT_DOMAINS':     _load_string_array(source, 'THROWAWAY_TENANT_DOMAINS'),
        'BLACKLIST_REFUSED_HOSTS':      _load_string_array(source, 'BLACKLIST_REFUSED_HOSTS'),
        'SHARED_SENDER_HOSTS':          _load_string_array(source, 'SHARED_SENDER_HOSTS'),
        'TOLL_FREE_DIGIT_RUN':          _load_single_regex(source, 'TOLL_FREE_DIGIT_RUN'),
        'CALLBACK_PHONE_PATTERN':       _load_single_regex(source, 'CALLBACK_PHONE_PATTERN'),
        'CALENDAR_LURE_PATTERNS':       _load_regex_array(source, 'CALENDAR_LURE_PATTERNS'),
        'CALENDAR_SAFE_LINK_DOMAINS':   _load_string_array(source, 'CALENDAR_SAFE_LINK_DOMAINS'),
        'HEADLINE_NAME_SEPARATORS':     _load_string_array(source, 'HEADLINE_NAME_SEPARATORS'),
        'MILL_POSTAL_NEEDLES':          _load_string_array(source, 'MILL_POSTAL_NEEDLES', allow_spaces=True),
        'MILL_PROMO_PUBLISHERS':        _load_string_array(source, 'MILL_PROMO_PUBLISHERS', allow_spaces=True),
        'BAYES':                        _load_bayes_table(source),
        'SPONSORED_AD_PATTERNS':        _load_regex_array(source, 'SPONSORED_AD_PATTERNS'),
        'ACCOUNT_REVIEW_PATTERNS':      _load_regex_array(source, 'ACCOUNT_REVIEW_PATTERNS'),
        'WALLET_BRAND_DOMAINS':         _load_string_array(source, 'WALLET_BRAND_DOMAINS'),
        'GAMBLING_PROMO_PATTERNS':      _load_regex_array(source, 'GAMBLING_PROMO_PATTERNS'),
        'RANDOM_LOCAL_PART_PATTERNS':   _load_regex_array(source, 'RANDOM_LOCAL_PART_PATTERNS'),
        'IMPERSONATED_SUPPORT_BRANDS':  _load_string_array(
            source, 'IMPERSONATED_SUPPORT_BRANDS', allow_spaces=True),
        'BILLING_LANGUAGE_PATTERNS':    _load_regex_array(source, 'BILLING_LANGUAGE_PATTERNS'),
        'RFC2822_QUOTED_NAME':          _load_single_regex(source, 'RFC2822_QUOTED_NAME'),
        'IANA_TLDS':                    _load_string_array(source, 'IANA_TLDS'),
        'PRIVATE_TLDS':                 _load_string_array(source, 'PRIVATE_TLDS'),
        'TLD_SNAPSHOT_DATE':            re.search(r"const TLD_SNAPSHOT_DATE = '([0-9-]+)';", source).group(1),
        'TLD_SNAPSHOT_MAX_AGE_DAYS':    int(re.search(r'const TLD_SNAPSHOT_MAX_AGE_DAYS = (\d+);', source).group(1)),
        'LIMITS':                       limits,
        # Both parsed by the same generic loader — keys are discovered from the
        # source, not hardcoded, so new brands/domain groups need no edit here.
        'DEFAULT_DOMAINS':              _load_object_of_string_arrays(source, 'DEFAULT_DOMAINS'),
        'BRAND_CTA_DOMAINS':            _load_object_of_string_arrays(source, 'BRAND_CTA_DOMAINS'),
    }


# =============================================================================
# Loaded Constants (single source of truth — all from the .gs source)
# =============================================================================

# The source arrives through sources.json, so the split of SpamDetector.gs
# into 21 files needed no change here. _GS_SOURCE is the concatenation Apps
# Script itself would build; scripts/sources.py is the only thing that knows
# which files that is.
sys.path.insert(0, str(Path(__file__).parent.parent / 'scripts'))
import sources as _sources  # noqa: E402  (path must be set up first)

try:
    _GS_SOURCE = _sources.concat_source()
except Exception as _e:
    print(f'\nFATAL: Could not read the Apps Script source — {_e}', file=sys.stderr)
    print('Check sources.json and that every file it lists exists.', file=sys.stderr)
    sys.exit(1)

try:
    _gs = _load_gs_constants(_GS_SOURCE)
except Exception as _e:
    print(f'\nFATAL: Could not parse the Apps Script source — {_e}', file=sys.stderr)
    print(f'Files parsed: {", ".join(_sources.source_names())}', file=sys.stderr)
    print('Check that they have not been reformatted.', file=sys.stderr)
    sys.exit(1)

CLICKBAIT_PATTERNS              = _gs['CLICKBAIT_PATTERNS']
BODY_CRYPTO_PATTERNS            = _gs['BODY_CRYPTO_PATTERNS']
BODY_FEAR_PATTERNS              = _gs['BODY_FEAR_PATTERNS']
BODY_SURVEY_SCAM_PATTERNS       = _gs['BODY_SURVEY_SCAM_PATTERNS']
BODY_UNICODE_PATTERNS           = _gs['BODY_UNICODE_PATTERNS']
FEAR_PATTERNS                   = _gs['FEAR_PATTERNS']
MARKETING_PATTERNS              = _gs['MARKETING_PATTERNS']
BULK_EMAIL_FINGERPRINTS         = _gs['BULK_EMAIL_FINGERPRINTS']
IMPERSONATION_SUBJECT_PATTERNS  = _gs['IMPERSONATION_SUBJECT_PATTERNS']
CLOUD_SERVICE_DOMAINS           = _gs['CLOUD_SERVICE_DOMAINS']
BRAND_CTA_DOMAINS               = _gs['BRAND_CTA_DOMAINS']
LINK_WRAPPER_DOMAINS            = _gs['LINK_WRAPPER_DOMAINS']
TRACKER_LABELS                  = _gs['TRACKER_LABELS']
CTA_VERB_PATTERN                = _gs['CTA_VERB_PATTERN']
RFC5322_DATE_PATTERN            = _gs['RFC5322_DATE_PATTERN']
FREE_MAIL_DOMAINS               = _gs['FREE_MAIL_DOMAINS']
THROWAWAY_TENANT_DOMAINS        = _gs['THROWAWAY_TENANT_DOMAINS']
BLACKLIST_REFUSED_HOSTS         = _gs['BLACKLIST_REFUSED_HOSTS']
SHARED_SENDER_HOSTS             = _gs['SHARED_SENDER_HOSTS']
TOLL_FREE_DIGIT_RUN             = _gs['TOLL_FREE_DIGIT_RUN']
RANDOM_LOCAL_PART_PATTERNS      = _gs['RANDOM_LOCAL_PART_PATTERNS']
IMPERSONATED_SUPPORT_BRANDS     = _gs['IMPERSONATED_SUPPORT_BRANDS']
BILLING_LANGUAGE_PATTERNS       = _gs['BILLING_LANGUAGE_PATTERNS']
CALLBACK_PHONE_PATTERN          = _gs['CALLBACK_PHONE_PATTERN']
CALENDAR_LURE_PATTERNS          = _gs['CALENDAR_LURE_PATTERNS']
CALENDAR_SAFE_LINK_DOMAINS      = _gs['CALENDAR_SAFE_LINK_DOMAINS']
HEADLINE_NAME_SEPARATORS        = _gs['HEADLINE_NAME_SEPARATORS']
SPONSORED_AD_PATTERNS           = _gs['SPONSORED_AD_PATTERNS']
GAMBLING_PROMO_PATTERNS         = _gs['GAMBLING_PROMO_PATTERNS']
ACCOUNT_REVIEW_PATTERNS         = _gs['ACCOUNT_REVIEW_PATTERNS']
WALLET_BRAND_DOMAINS            = _gs['WALLET_BRAND_DOMAINS']
# Signal 20 direct table, shared with test_disposition.js.
ACCOUNT_REVIEW_CASES = json.loads((Path(__file__).parent / 'account_review_cases.json').read_text(encoding='utf-8'))
# Signal 19 direct table, shared with test_disposition.js so both languages pin the same cases.
GAMBLING_PROMO_CASES = json.loads((Path(__file__).parent / 'gambling_promo_cases.json').read_text(encoding='utf-8'))
MILL_POSTAL_NEEDLES             = _gs['MILL_POSTAL_NEEDLES']
MILL_PROMO_PUBLISHERS           = _gs['MILL_PROMO_PUBLISHERS']


def _fold_ad_text(s):
    """Mirror of foldAdText() in Signals.gs (v6.107.0): the one fold Signal 16 matches against."""
    return re.sub(' +', ' ', re.sub('[^a-z0-9 ]', ' ', _normalize_ad_text(s))).strip()


def _mill_promo_credit(text):
    """Mirror of millPromoCredit() in Signals.gs (Signal 16 (c), v6.102.0)."""
    fold = _fold_ad_text
    lines = re.split(r'\r?\n', text or '')
    start = next((i + 1 for i, line in enumerate(lines)
                  if fold(line) == 'sponsored content'), -1)
    if start == -1:
        return ''
    after = ' ' + fold('\n'.join(lines[start:])) + ' '
    found = [p for p in MILL_PROMO_PUBLISHERS if ' ' + p + ' ' in after]
    return found[0] + ' + ' + found[1] if len(found) >= 2 else ''
BAYES_TABLE                     = _gs['BAYES']['table']
BAYES_QUARANTINE_SCORE          = _gs['BAYES']['threshold']
BAYES_TOP_K                     = _gs['BAYES']['top_k']
BAYES_RULE_ENABLED              = _gs['BAYES']['enabled']
RFC2822_QUOTED_NAME             = _gs['RFC2822_QUOTED_NAME']
WHITELISTED_DOMAINS             = _gs['DEFAULT_DOMAINS']['legitimate']
BLACKLISTED_DOMAINS             = _gs['DEFAULT_DOMAINS']['suspicious']
MAX_DISPLAY_NAME_LENGTH         = _gs['LIMITS']['maxDisplayNameLength']
MAX_INPUT_CHARS                 = _gs['LIMITS']['maxInputChars']
MAX_LOG_CHARS                   = _gs['LIMITS']['maxLogChars']
MAX_HTML_SCAN_CHARS             = _gs['LIMITS']['maxHtmlScanChars']
MAX_ANCHORS_SCANNED             = _gs['LIMITS']['maxAnchorsScanned']
MAX_ANCHOR_TEXT_CHARS           = _gs['LIMITS']['maxAnchorTextChars']
MAX_ANCHOR_TAG_CHARS            = _gs['LIMITS']['maxAnchorTagChars']
MAX_RAW_SCAN_CHARS              = _gs['LIMITS']['maxRawScanChars']
IANA_TLDS                       = frozenset(_gs['IANA_TLDS'])
PRIVATE_TLDS                    = frozenset(_gs['PRIVATE_TLDS'])
TLD_SNAPSHOT_DATE               = _gs['TLD_SNAPSHOT_DATE']
TLD_SNAPSHOT_MAX_AGE_DAYS       = _gs['TLD_SNAPSHOT_MAX_AGE_DAYS']


# =============================================================================
# Gmail API Method Whitelist
#
# The Advanced Gmail Service in Apps Script does NOT expose every REST API
# method. Notably, single-message delete() does not exist — only batchDelete().
# This whitelist is used by validate_api_methods() to catch bad method calls
# before they reach production (where they'd silently fail or throw).
#
# Source: https://developers.google.com/apps-script/advanced/gmail
# =============================================================================

GMAIL_API_METHODS = {
    'Gmail.Users.Messages': {
        'batchDelete', 'batchModify', 'get', 'insert', 'list',
        'modify', 'send', 'trash', 'untrash',
    },
    'Gmail.Users.Threads': {
        'get', 'list', 'modify', 'trash', 'untrash',
    },
    'Gmail.Users.Labels': {
        'create', 'get', 'list', 'patch', 'update',
    },
}


# =============================================================================
# Helper Functions
# =============================================================================

# =============================================================================
# Link-Graph Helpers — mirrors of the the .gs source implementations
#
# These functions must behave identically to their the .gs source
# counterparts. They cannot be loaded from source (they are code, not data).
#
# Parity is no longer maintained by hand. run_parity_tests() (Phase 7) runs
# every .eml fixture through BOTH this mirror and the shipped JavaScript and
# fails on any disagreement, so drift is caught mechanically rather than by
# remembering to update two copies of a table. Change one side and the suite
# tells you about the other.
# =============================================================================

_ENTITY_HEX = re.compile(r'&#x([0-9a-f]{1,6});', re.I)
_ENTITY_DEC = re.compile(r'&#(\d{1,7});')
_TAG_RE     = re.compile(r'<[^>]{0,2000}>')
_ATTR_RE_CACHE = {}


def _attr_re(names):
    r"""Compile (and cache) an attribute matcher for an alternation of names.

    [\s/] not just \s: HTML5 allows '/' as an attribute separator, so
    <a/href="..."> is a valid anchor clients navigate normally.
    """
    if names not in _ATTR_RE_CACHE:
        _ATTR_RE_CACHE[names] = re.compile(
            r'''[\s/](?:%s)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]*))''' % names,
            re.I)
    return _ATTR_RE_CACHE[names]


def _extract_attribute_values(fragment, names):
    """Mirror of extractAttributeValues()."""
    out = []
    if not fragment:
        return out
    for m in _attr_re(names).finditer(fragment):
        v = m.group(1)
        if v is None:
            v = m.group(2)
        if v is None:
            v = m.group(3)
        if v:
            out.append(_decode_html_entities(v))
        if len(out) >= 32:
            break
    return out


def _find_tag_end(html, start_idx, limit):
    r"""Mirror of findTagEnd(). Quote-aware scan for the real closing '>'.

    A regex like <a\s[^>]*> stops at the first '>', including one inside a
    quoted attribute value, so <a title=">" href="..."> lost its href.
    """
    quote = ''
    end = min(start_idx + limit, len(html))
    for i in range(start_idx, end):
        c = html[i]
        if quote:
            if c == quote:
                quote = ''
            continue
        if c in ('"', "'"):
            quote = c
            continue
        if c == '>':
            return i
    return -1
_SCHEME_RE  = re.compile(r'^([a-z][a-z0-9+.\-]*):/*', re.I)


def _decode_entity(match, base):
    """Shared body for hex/decimal entity substitution, with a range guard."""
    try:
        cp = int(match.group(1), base)
    except ValueError:
        return ''
    return chr(cp) if 0 < cp <= 0x10FFFF else ''


def _decode_html_entities(text):
    """Mirror of decodeHtmlEntities(). Numeric first, &amp; last (no double-decode)."""
    if not text:
        return ''
    s = _ENTITY_HEX.sub(lambda m: _decode_entity(m, 16), str(text))
    s = _ENTITY_DEC.sub(lambda m: _decode_entity(m, 10), s)
    for ent, rep in (('&nbsp;', ' '), ('&shy;', ''), ('&quot;', '"'),
                     ('&apos;', "'"), ('&lt;', '<'), ('&gt;', '>'), ('&amp;', '&')):
        s = re.sub(ent, rep, s, flags=re.I)
    return s


def _extract_url_host(href):
    """Mirror of extractUrlHost(). See that function for why each step exists."""
    if not href:
        return ''
    s = re.sub(r'[\t\r\n]', '', str(href)).strip()
    if not s:
        return ''
    s = s.replace('\\', '/')

    scheme = _SCHEME_RE.match(s)
    if scheme:
        if scheme.group(1).lower() not in ('http', 'https'):
            return ''
        authority = s[len(scheme.group(0)):]
    elif s[:2] == '//':
        authority = s[2:]
    else:
        return ''

    end = re.search(r'[/?#]', authority)
    if end:
        authority = authority[:end.start()]

    at = authority.rfind('@')          # LAST '@' — browser semantics
    if at != -1:
        authority = authority[at + 1:]

    if authority[:1] == '[':           # IPv6 literal
        close = authority.find(']')
        if close != -1:
            authority = authority[:close + 1]
    else:
        colon = authority.find(':')
        if colon != -1:
            authority = authority[:colon]

    return authority.lower().rstrip('.')


def _host_matches_domain(host, domain):
    """Mirror of hostMatchesDomain(). Exact or dot-suffix — never substring."""
    if not host or not domain:
        return False
    return host == domain or host.endswith('.' + domain)


def _registrable_root(host):
    """Mirror of registrableRoot() (LinkGraph.gs): last two labels, three under a generic
    second level in a two-letter ccTLD (example.co.uk)."""
    if not host:
        return ''
    labels = host.split('.')
    if len(labels) <= 2:
        return host
    generic = labels[-2] in ('co', 'com', 'org', 'net', 'gov', 'ac', 'edu')
    take = 3 if (len(labels[-1]) == 2 and generic) else 2
    return '.'.join(labels[-take:])


def _persona_name_key(header_value):
    """Mirror of personaNameKey() (Text.gs): display-name text as ASCII letters only."""
    v = re.sub(r'<[^>]*>', ' ', header_value or '')
    toks = [t for t in re.split(r'[\t\n\v\f\r ,;"()]+', v) if '@' not in t]
    return re.sub(r'[^a-z]+', '', ''.join(toks).lower())


def _is_shared_sender_host(domain):
    """Mirror of isSharedSenderHost() (Verdict.gs): host-suffix match on the shared lists."""
    for lst in (FREE_MAIL_DOMAINS, THROWAWAY_TENANT_DOMAINS, BLACKLIST_REFUSED_HOSTS,
                SHARED_SENDER_HOSTS):
        for e in lst:
            if domain == e or domain.endswith('.' + e):
                return True
    return False


def _apple_relay_origin_host(address):
    """Mirror of appleRelayOriginHost(). '' unless the exact observed shape."""
    if not address or '@' not in address:
        return ''
    at = address.rfind('@')
    host = address[at + 1:].lower().rstrip('.')
    if host not in ('icloud.com', 'privaterelay.appleid.com'):
        return ''
    local = address[:at].lower()
    marker = local.rfind('_at_')
    if marker <= 0:
        return ''
    parts = local[marker + 4:].split('_')
    if len(parts) < 4:
        return ''
    tokens, labels = parts[-2:], parts[:-2]
    if not all(re.fullmatch(r'[a-z0-9]+', t) for t in tokens):
        return ''
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', l) for l in labels):
        return ''
    if re.fullmatch(r'[0-9]+', labels[-1]):
        return ''
    return '.'.join(labels)


def _blacklist_entry_behind_apple_relay(address):
    """Mirror of blacklistEntryBehindAppleRelay(): full-domain entries only."""
    origin = _apple_relay_origin_host(address)
    for domain in (BLACKLISTED_DOMAINS if origin else []):
        if '.' in domain and '@' not in domain and _host_matches_domain(origin, domain):
            return domain
    return None


def _address_matches_domain(address, domain):
    """Mirror of addressMatchesDomain().

    Substring entries are tested against the HOST only — never the full
    address. The local part is attacker-chosen, so matching it made
    'dragonfly' whitelist dragonfly@attacker.tld and 'financebuzz' blacklist
    (hence permanently delete) financebuzz@realcompany.com.
    """
    if not address or not domain:
        return False
    at = address.rfind('@')
    host = (address if at == -1 else address[at + 1:]).lower().rstrip('.')
    if '.' not in domain or '@' in domain:
        if '@' in domain:
            # localpart@hostprefix entries must start the address AND end on a
            # domain-label boundary, or 'customerservice@stan' also whitelists
            # 'customerservice@stanley-evil.com'.
            if not address.startswith(domain):
                return False
            nxt = address[len(domain):len(domain) + 1]
            return nxt == '' or nxt == '.'
        return domain in host
    return _host_matches_domain(host, domain)


def _is_link_wrapper_host(host, sender_host=''):
    """Mirror of isLinkWrapperHost().

    The leftmost-label heuristic is honoured ONLY when the host sits under the
    sender's own domain. Applied globally it was a one-CNAME bypass: a lure at
    r.evil.com or click.evil.com made Signal 7 abstain regardless of who owned
    the parent domain.
    """
    if not host:
        return False
    if any(_host_matches_domain(host, d) for d in LINK_WRAPPER_DOMAINS):
        return True
    if not sender_host:
        return False
    first = host.split('.')[0]
    if first not in TRACKER_LABELS:
        return False
    parent = host[len(first) + 1:]
    return bool(parent) and (_host_matches_domain(parent, sender_host) or
                             _host_matches_domain(sender_host, parent))


def _unwrap_google_redirect(href):
    """Mirror of unwrapGoogleRedirect(): the q= destination of a
    www.google.com/url link, decoded like decodeURIComponent (malformed ->
    the href unchanged), else the href itself."""
    s = href or ''
    m = re.match(r'https?://(?:www\.)?google\.com/url\?(?:[^#&]*&)*?q=([^&#]*)', s, re.I)
    if not m:
        return s
    q = m.group(1).replace('+', ' ')
    if re.search(r'%(?![0-9A-Fa-f]{2})', q):
        return s            # decodeURIComponent throws on a malformed escape
    try:
        return urllib.parse.unquote(q, errors='strict')
    except UnicodeDecodeError:
        return s            # ...and on invalid UTF-8


def _extract_anchors(html):
    """Mirror of extractAnchors().

    Character-scan for the tag end rather than a regex, and harvests the
    accessible-name attributes (alt/title/aria-label) alongside visible text —
    an image-only CTA has no text node at all, which used to defeat Signal 7
    entirely even though a mail client shows the user the alt text.
    """
    out = []
    if not html:
        return out

    scan = html[:MAX_HTML_SCAN_CHARS] if len(html) > MAX_HTML_SCAN_CHARS else html
    lower = scan.lower()
    search_from = 0

    while len(out) < MAX_ANCHORS_SCANNED:
        tag_start = lower.find('<a', search_from)
        if tag_start == -1:
            break

        nxt = scan[tag_start + 2:tag_start + 3]
        if nxt != '/' and not re.match(r'\s', nxt or ''):
            search_from = tag_start + 2
            continue

        tag_end = _find_tag_end(scan, tag_start, MAX_ANCHOR_TAG_CHARS)
        if tag_end == -1:
            search_from = tag_start + 2
            continue

        tag = scan[tag_start:tag_end + 1]
        hrefs = _extract_attribute_values(tag, 'href')
        search_from = tag_end + 1
        if not hrefs:
            continue

        text_start = tag_end + 1
        close_idx = lower.find('</a', text_start)
        cap = min(text_start + MAX_ANCHOR_TEXT_CHARS, len(scan))
        text_end = cap if (close_idx == -1 or close_idx > cap) else close_idx
        inner_raw = scan[text_start:text_end]

        visible = _decode_html_entities(_TAG_RE.sub('', inner_raw))
        accessible = ' '.join(
            _extract_attribute_values(tag, 'title|aria-label')
            + _extract_attribute_values(inner_raw, 'alt|title|aria-label'))

        text = re.sub(r'\s+', ' ', (visible + ' ' + accessible)).strip()
        out.append({'href': hrefs[0], 'text': text})

        if text_end > search_from:
            search_from = text_end

    return out


def _has_brand_mismatched_cta(html, sender_address):
    """Mirror of hasBrandMismatchedCta(). See that function for the four conditions."""
    if not html or '<a' not in html:
        return False

    at = sender_address.rfind('@') if sender_address else -1
    sender_host = '' if at == -1 else sender_address[at + 1:]

    for anchor in _extract_anchors(html):
        text = anchor['text']
        if not text:
            continue
        if not CTA_VERB_PATTERN.search(text):
            continue

        norm_text = re.sub(r'[^a-z0-9]+', '', text.lower())
        # Bound measured on the NORMALIZED text. Raw length was evadable two
        # ways: padding with U+200B (category Cf, which neither Python nor JS
        # \s matches, so it survived whitespace collapsing and inflated the
        # raw count) and plain verbosity — a natural 67-char label slipped
        # through. Counting only alphanumerics defeats both.
        if len(norm_text) > 80:
            continue

        for brand, legit in BRAND_CTA_DOMAINS.items():
            if brand not in norm_text:
                continue
            host = _extract_url_host(anchor['href'])
            if not host:
                break
            if any(_host_matches_domain(host, d) for d in legit):
                break
            if _is_link_wrapper_host(host, sender_host):
                break
            if sender_host and (_host_matches_domain(host, sender_host) or
                                _host_matches_domain(sender_host, host)):
                break
            return True

    return False


def decode_email_header(header_value):
    """
    Decode an email header value per RFC 2047.

    Handles encoded-word syntax (e.g., =?utf-8?B?...?=) that mail clients use
    for non-ASCII characters in subject lines and sender names.

    Args:
        header_value: Raw header string, possibly with RFC 2047 encoded words.

    Returns:
        Decoded Unicode string. Returns empty string if header_value is falsy.
    """
    if not header_value:
        return ''

    # Split into (bytes_or_str, charset) tuples per RFC 2047
    decoded_parts = decode_header(header_value)

    # Reassemble: decode bytes with their declared charset, pass strings through
    result = ''
    for part, encoding in decoded_parts:
        if isinstance(part, bytes):
            result += part.decode(encoding or 'utf-8', errors='replace')
        else:
            result += part
    return result


class ParsedEmail(NamedTuple):
    """
    Fields extracted from an .eml, mirroring what collectSignals() reads.

    A NamedTuple rather than a bare tuple: this shape has grown three times
    (body, has_attachment, html) and each growth silently broke every unpack
    site with an arity error at runtime. Named access means the next field is
    free. Field order matches analyze_email()'s positional parameters so
    analyze_email(*parsed) stays valid, but prefer named access at call sites.
    """
    subject: str
    from_field: str
    has_bulk_service: bool
    body: str
    has_attachment: bool
    html: str
    raw: str    # full RFC 822 text — mirrors getRawContent(); Signals 2f/2g read headers


def _html_to_plain(markup):
    """The text GmailMessage.getPlainBody() gives for HTML-only mail: what a reader sees.

    Until v6.123.0 the harness only stripped tags, so <style> contents counted as words. The
    Trade Signal Watch miss scored 595 here (caught) on CSS words like "button" and "hidden",
    and 525 (missed) in production: the suite was green on mail that reached the inbox.
    """
    t = re.sub(r'<!--.*?-->', ' ', markup, flags=re.S)
    t = re.sub(r'<(style|script|head)\b[^>]*>.*?</\1\s*>', ' ', t, flags=re.S | re.I)
    t = re.sub(r'<[^>]+>', ' ', t)
    return re.sub(r'\s+', ' ', _html.unescape(t)).strip()


def parse_eml(filepath):
    """
    Parse an .eml file and extract the fields needed for spam analysis.

    Reads the file twice: once as a structured email (for decoded headers) and
    once as raw text (to check for bulk email service signatures in headers
    that the email library doesn't expose).

    Args:
        filepath: Path to the .eml file.

    Returns:
        A ParsedEmail. `html` is the raw, UNSTRIPPED HTML part — required by
        the brand-CTA signal, which needs anchor hrefs paired with link text.
    """
    # Parse structured email for decoded headers (Subject, From, etc.)
    try:
        with open(filepath, 'rb') as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
    except Exception as e:
        raise ValueError(f'Failed to parse {Path(filepath).name}: {e}') from e

    # Re-read as raw text — bulk service indicators live in Received/Return-Path
    # headers that the email library doesn't expose as structured fields
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    # Case-insensitive check using BULK_EMAIL_FINGERPRINTS loaded from the .gs source
    content_lower = content.lower()
    has_amazon_ses = any(fp in content_lower for fp in BULK_EMAIL_FINGERPRINTS)

    # Decode headers (handles RFC 2047 encoded-words like =?utf-8?B?...?=)
    subject = decode_email_header(msg.get('subject', ''))
    from_raw = decode_email_header(msg.get('from', ''))
    # Strip outer RFC 2822 quotes from display names using the RFC2822_QUOTED_NAME
    # pattern loaded from the .gs source — same normalization as getFrom() in GAS
    from_field = RFC2822_QUOTED_NAME.sub(r'\1\2', from_raw)

    # Extract plain-text body for body-only pattern checks (e.g. crypto airdrop)
    body = ''
    has_attachment = False
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            disp = part.get_content_disposition() or ''
            if ct == 'text/plain' and not body:
                body = part.get_content()
            elif disp == 'attachment' or (ct not in ('text/plain', 'text/html', 'multipart/mixed',
                                                      'multipart/alternative', 'multipart/related')):
                if part.get_filename():
                    has_attachment = True
    elif msg.get_content_type() == 'text/plain':
        body = msg.get_content()
    elif msg.get_content_type() == 'text/html':
        # HTML-only single-part message — visible text, as getPlainBody() returns
        body = _html_to_plain(msg.get_content())

    # Raw HTML part, retained UNSTRIPPED — mirrors message.getBody() in GS.
    #
    # Collected in its own independent pass, NOT bolted onto the `if not body`
    # fallback below. A multipart/alternative message with a text/plain part
    # never reaches that fallback, so hanging `html` off it would silently
    # yield '' for most real email — including the brand-CTA phish fixture,
    # leaving the new signal dead in the harness while live in production.
    #
    # Parity note: GAS getBody() on a plain-text-only message returns the
    # HTML-escaped plain text, whereas this returns ''. Inert for an anchor
    # scan (plain text has no <a href>), but don't "fix" it without checking.
    html = ''
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/html' and not part.get_content_disposition():
                html = part.get_content()
                break
    elif msg.get_content_type() == 'text/html':
        html = msg.get_content()

    # HTML fallback for multipart messages with no text/plain part
    if not body and html:
        body = _html_to_plain(html)

    return ParsedEmail(subject, from_field, has_amazon_ses, body, has_attachment, html, content)


def _raw_header(raw, name):
    """Mirror of getRawHeader() in the .gs source: first occurrence, header
    block only, folded lines unfolded, trimmed, capped at 200 chars."""
    raw = (raw or '').replace('\r\n', '\n')
    end = raw.find('\n\n')
    headers = re.sub(r'\n[ \t]+', ' ', raw if end == -1 else raw[:end])
    prefix = name.lower() + ':'
    for line in headers.split('\n'):
        if line.lower().startswith(prefix):
            return line[len(prefix):].strip()[:200]
    return None


def _is_unknown_tld(host):
    """Mirror of isUnknownTld() in Text.gs (v6.110.0): abstains on anything it cannot judge."""
    h = str(host or '').lower()
    if h.endswith('.'):
        h = h[:-1]
    dot = h.rfind('.')
    if dot <= 0:
        return False
    label = h[dot + 1:]
    if not (re.fullmatch(r'[a-z]{2,63}', label) or re.fullmatch(r'xn--[a-z0-9-]{1,59}', label)):
        return False
    return label not in IANA_TLDS and label not in PRIVATE_TLDS


def _dkim_identity_domain(part, key):
    """Mirror of dkimIdentityDomain() in Text.gs."""
    at = part.find(key)
    if at == -1:
        return ''
    i = at + len(key)
    if part[i:i + 1] == '"':
        i += 1
    start = i
    while i < len(part) and part[i] not in ' \t;("':
        i += 1
    v = part[start:i]
    v = v[v.rfind('@') + 1:]
    return v[:-1] if v.endswith('.') else v


def _unknown_tld_org_domain(host):
    """Mirror of unknownTldOrgDomain() in Text.gs: the last two labels."""
    return '.'.join(str(host or '').split('.')[-2:])


# Signal 18 judges the age of the TLD snapshot against the clock. Both suites FREEZE it for the
# fixtures (tests/parity_signals.js wraps fakeTldSender with the same instant), or every fixture
# check would go red by itself a year after the snapshot (PR #39 review round 2).
SIGNAL18_FROZEN_NOW_MS = 1795478400000   # 2026-11-24T00:00:00Z


# JS stripHtmlTags() collapses /\s+/; spell the JS \s set out (Python's \s differs).
_JS_WS_RUN = r'[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+'


def _replace_angles(text, replacement, min_inner):
    """Mirror of replaceAngles() in LinkGraph.gs: linear, unlike re.sub(r'<[^>]*>') (quadratic on '<' runs)."""
    out, pos, lt = [], 0, text.find('<')
    while lt != -1:
        gt = text.find('>', lt + 1)
        if gt == -1:
            break
        if gt - lt - 1 >= min_inner:
            out.append(text[pos:lt] + replacement)
            pos = gt + 1
            lt = text.find('<', pos)
        else:
            lt = text.find('<', lt + 1)
    out.append(text[pos:])
    return ''.join(out)


def _strip_html_view(html):
    """Mirror of stripHtmlTags(): tags become spaces, whitespace collapses."""
    return re.sub(_JS_WS_RUN, ' ', _replace_angles(html or '', ' ', 1)).strip()


def _is_gambling_promo(text):
    """Mirror of Signal 19's isGamblingPromo() in Signals.gs (v6.121.0)."""
    t = _normalize_ad_text(text)
    return bool(GAMBLING_PROMO_PATTERNS[0].search(t)) and bool(GAMBLING_PROMO_PATTERNS[1].search(t))


def _is_account_review_lure(display_name, host, text):
    """Mirror of Signal 20's isReviewLure() in Signals.gs (v6.122.0)."""
    p = ACCOUNT_REVIEW_PATTERNS
    name = _normalize_ad_text(display_name).strip()
    t = _normalize_ad_text(text).strip()
    brand_host = any(_host_matches_domain(host, d) for d in WALLET_BRAND_DOMAINS)
    return bool((p[0].search(t) and p[1].search(t) and p[2].search(name) and not brand_host) or
                (p[3].search(name) and p[4].search(t)))


def _fake_tld_sender(from_header, raw, now_ms):
    """Mirror of fakeTldSender() in Text.gs (Signal 18, v6.110.0)."""
    import datetime
    snap = datetime.datetime.fromisoformat(TLD_SNAPSHOT_DATE + 'T00:00:00+00:00').timestamp() * 1000
    if not (now_ms >= snap) or now_ms - snap > TLD_SNAPSHOT_MAX_AGE_DAYS * 86400000:
        return False
    f = str(from_header or '').strip(' \t\r\n')   # linear; mirrors trimSpTab(v, ' \\t\\r\\n')
    lts, gts = f.count('<'), f.count('>')
    if lts == 0 and gts == 0:
        if re.search(r'[ \t\r\n]', f):
            return False
        addr = f
    elif lts == 1 and gts == 1 and f.endswith('>') and f.find('<') < len(f) - 1:
        addr = f[f.find('<') + 1:-1].strip(' \t')
    else:
        return False
    addr = addr.lower()
    at = addr.find('@')
    if at <= 0 or addr.find('@', at + 1) != -1:
        return False
    domain = addr[at + 1:]
    if not re.fullmatch(r'[a-z0-9.\-]+', domain) or not _is_unknown_tld(domain):
        return False
    if domain.endswith('.'):
        domain = domain[:-1]
    from_org = _unknown_tld_org_domain(domain)
    r = (raw or '').encode('utf-16-le', 'surrogatepass')[:2 * MAX_RAW_SCAN_CHARS].decode('utf-16-le', 'ignore')
    r = r.replace('\r\n', '\n')
    end = r.find('\n\n')
    lines = re.sub(r'\n[ \t]+', ' ', r if end == -1 else r[:end]).split('\n')
    hosts = []
    for line in lines:
        if not line.lower().startswith('list-unsubscribe:'):
            continue
        lu, pos = line[len('list-unsubscribe:'):], 0
        while True:
            op = lu.find('<', pos)
            if op == -1:
                break
            cl = lu.find('>', op + 1)
            if cl == -1:
                break
            uri = lu[op + 1:cl].strip(' \t').lower()
            pos = cl + 1
            if uri.startswith('http://') or uri.startswith('https://'):
                hosts.append(re.split(r'[/?#:]', uri[uri.find('//') + 2:])[0])
            elif uri.startswith('mailto:'):
                mat = uri.rfind('@')
                if mat != -1:
                    hosts.append(re.split(r'[?#]', uri[mat + 1:])[0])
    if not hosts:
        return False
    for h in hosts:
        if not _is_unknown_tld(h):
            return False
        if _unknown_tld_org_domain(h[:-1] if h.endswith('.') else h) == from_org:
            return False
    for line in lines:
        line = line.lower()
        if not line.startswith('authentication-results:'):
            continue
        for part in line.split(';'):
            if 'dkim=pass' not in part:
                continue
            for d in (_dkim_identity_domain(part, 'header.d='), _dkim_identity_domain(part, 'header.i=')):
                if d and _unknown_tld_org_domain(d) == from_org:
                    return False
    return True


def _header_display_name(value):
    """Mirror of headerDisplayName() in the .gs source: text before the first
    '<', format characters removed, quotes/dots/commas to spaces, lowercased,
    split on [ \\t] (never \\s — JS and Python disagree on it), words sorted.
    '' when the header has no angle-bracketed address."""
    value = value or ''
    lt = value.find('<')
    if lt == -1:
        return ''
    name = re.sub('[\u00AD\u200B-\u200F\u2060\uFEFF]', '', value[:lt])
    name = re.sub(r'[".,]', ' ', name).lower()
    return ' '.join(sorted(w for w in re.split(r'[ \t]+', name) if w))


def _canonical_mailbox(address):
    """Mirror of canonicalMailbox(): lowercase, drop +tag; for gmail.com and
    googlemail.com also drop dots and fold the domain to gmail.com."""
    addr = (address or '').lower()
    at = addr.rfind('@')
    if at <= 0:
        return addr
    local, domain = addr[:at], addr[at + 1:]
    plus = local.find('+')
    if plus > 0:
        local = local[:plus]
    if domain in ('gmail.com', 'googlemail.com'):
        local, domain = local.replace('.', ''), 'gmail.com'
    return local + '@' + domain


def _header_addresses(value):
    """Mirror of headerAddresses(): split on one character class (linear),
    keep tokens with an '@' after the first character, lowercased."""
    # JS \s spelled out: Python's adds U+001C-1F and U+0085 and lacks U+FEFF.
    return [t.lower() for t in re.split(
        r'[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff,;<>"():]+',
        value or '') if t.find('@') > 0]


def _local_part_words(addresses):
    """Mirror of localPartWords(): letter-only words of each local part."""
    words = []
    for a in addresses:
        words.extend(w for w in re.split(r'[^a-z]+', a[:a.rfind('@')]) if w)
    return words


def _deobfuscate_phone_text(text):
    """Mirror of deobfuscatePhoneText(): NFKC, re-capped; in each run of
    [0-9o] that holds a digit, o -> 0 (one linear pass); single spaced digits
    joined into one run."""
    t = unicodedata.normalize('NFKC', text or '')[:MAX_RAW_SCAN_CHARS]
    t = ''.join(p.replace('o', '0') if re.search(r'[0-9]', p) else p
                for p in re.split(r'([^0-9o]+)', t))
    return re.sub(r'(?<![0-9])([0-9]) (?=[0-9](?![0-9]))', r'\g<1>', t)


def _decoded_to(raw):
    """The To header as Gmail's getTo() returns it: unfolded and RFC 2047
    decoded. Feeds both the Python mirror and the JS bridge's getTo() stub, so
    the two always see the same value."""
    hdr = HeaderParser(policy=policy.compat32).parsestr(raw or '', headersonly=True).get('To')
    return decode_email_header(re.sub(r'\r?\n[ \t]+', ' ', str(hdr))) if hdr else ''


def _header_mailboxes(value):
    """Mirror of headerMailboxes(): every address in a header, canonicalised."""
    return [_canonical_mailbox(a) for a in _header_addresses(value)]


def _has_random_case_label(domain):
    """Mirror of hasRandomCaseLabel() in the .gs source."""
    for label in (domain or '').split('.'):
        letters = re.sub(r'[^A-Za-z]', '', label)
        upper = lower = switches = run = max_run = 0
        for j, ch in enumerate(letters):
            is_upper = 'A' <= ch <= 'Z'
            if is_upper:
                upper += 1; run = 0
            else:
                lower += 1; run += 1; max_run = max(max_run, run)
            if j > 0 and is_upper != ('A' <= letters[j - 1] <= 'Z'):
                switches += 1
        if upper >= 3 and lower >= 3 and switches >= 3 and max_run <= 3:
            return True
    return False


_AD_CONFUSABLES_FROM = '\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u03bf\u03bd\u03b9\u03c1'
_AD_CONFUSABLES_TO   = 'aeopcxyijsdovip'


def _normalize_ad_text(text):
    """Mirror of normalizeAdText(): entities, NFKC (re-capped), lower-case,
    lookalike letters, dashes, zero-width deletion, Unicode space collapse."""
    t = unicodedata.normalize('NFKC', _decode_html_entities(text))[:MAX_RAW_SCAN_CHARS].lower()
    t = t.translate({ord(f): ord(to) for f, to in zip(_AD_CONFUSABLES_FROM, _AD_CONFUSABLES_TO)})
    t = re.sub('[\u2010-\u2015\u2212]', '-', t)
    t = re.sub('[\u00ad\u200b-\u200f\u2060\ufeff]', '', t)
    return re.sub(r'[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+', ' ', t)


def _bayes_tokens(subject, body, has_list_unsubscribe):
    """Mirror of bayesTokens() (Bayes section of Text.gs): the SET of lower-cased words
    (3+ letters) and link hosts ("h_<host>") of subject + body, plus "f_lu" when a
    List-Unsubscribe header is present. Explicit character classes, no \\s and no \\b,
    so JS and Python cannot disagree on exotic whitespace."""
    # The JS cap is 65,536 UTF-16 code UNITS; Python slices code points. They differ for
    # astral characters (emoji), so cut in UTF-16 units here too (L5 review).
    raw_text = (subject or '') + ' ' + (body or '')
    raw_text = raw_text.encode('utf-16-le', 'surrogatepass')[:2 * MAX_RAW_SCAN_CHARS].decode('utf-16-le', 'ignore')
    t = unicodedata.normalize('NFKC', raw_text).lower()
    t = re.sub(r'https?://([^/ \t\r\n>]+)[^ \t\r\n>]*',
               lambda m: ' h_' + re.sub(r'^www\.', '', m.group(1)) + ' ', t)
    out = set(re.findall(r'h_[a-z0-9.\-]+|[a-z]{3,}', t))
    if has_list_unsubscribe:
        out.add('f_lu')
    return out


def _bayes_score(tokens):
    """Mirror of bayesScore(): sum of the BAYES_TOP_K largest weights among known tokens.
    The table holds POSITIVE integers only, so equal weights tie harmlessly (the sum is the
    same whichever is cut) and no appended word can lower the score."""
    return sum(sorted((BAYES_TABLE[t] for t in tokens if t in BAYES_TABLE), reverse=True)[:BAYES_TOP_K])


def _strip_quoted_and_forwarded(text):
    """Mirror of stripQuotedAndForwarded() (Text.gs): drop "> " quoted lines, cut at the
    first forwarded/original-message/"On ... wrote:" marker or Outlook "From:/Sent:" block.
    Lower-cased (not re.I) and [^\\n] (not ".") with an explicit whitespace class, exactly
    as the JS, so the two cannot disagree on U+017F, U+212A, \\r, U+2028 or U+FEFF."""
    if not text:
        return ''
    ws = '[ \\t\\r\\f\\v\\u00a0\\u2028\\u2029\\ufeff]*'
    marker = re.compile('^' + ws + r'(?:-{2,} ?(?:forwarded message|original message) ?-{2,}|'
                        r'begin forwarded message:?|on [^\n]{1,120} wrote:)' + ws + '$')
    lines = str(text).split('\n')
    kept = []
    for i, raw_line in enumerate(lines):
        line = raw_line.lower()
        if marker.match(line):
            break
        if (re.match('^' + ws + 'from:', line) and i + 1 < len(lines) and
                re.match('^' + ws + '(?:sent|date):', lines[i + 1].lower())):
            break
        if re.match('^' + ws + '>', line):
            continue
        kept.append(raw_line)
    return '\n'.join(kept)


def analyze_email(subject, from_field, has_amazon_ses, body='', has_attachment=False, html='', raw='', in_gmail_spam=False):
    """
    Run the detection logic against a single email's fields.

    Mirrors the analyzeMessage() function in the .gs source. Collects signals
    from multiple pattern categories, then applies the 9-rule decision logic.

    All patterns and constants used here are loaded from the .gs source at
    import time — any change to the source is automatically reflected.

    The detection pipeline:
        1. Check sender against blacklisted domains
        2. Inspect From display name for suspicious formatting
        3. Count clickbait pattern matches in subject + from
        4. Add body patterns (crypto, fear, survey-scam disclaimer, Unicode) and
           the header tells (forged Date/random-case domain, address-as-name)
           to the clickbait count
        5. Check for fear-mongering language
        6. Check for marketing sender format
        7. Check for empty subject + attachment, service impersonation, the
           link graph, the free-mail sender shape and callback phishing
        8. Apply the 9-rule decision logic (rules evaluated in priority order)

    Args:
        subject:        Decoded email subject line.
        from_field:     Decoded From header (display name + email address).
        has_amazon_ses: Whether bulk email service signatures were found.
        body:           Plain-text body for body-only pattern checks.
        has_attachment: Whether the message has one or more attachments.
        html:           Raw HTML body, for the link-graph (brand-CTA) signal.
        raw:            Full RFC 822 text, for the header tells (Signals 2f/2g).

    Returns:
        Tuple of (signals, is_spam, rule) where:
            - signals: Dict of all detected signal values and matched patterns
            - is_spam: Boolean verdict
            - rule: String describing which rule triggered (empty if not spam)
    """
    # Whitelist check — known legitimate senders bypass all detection.
    # Match against the email address only (not the display name) to prevent
    # display-name spoofing: "LinkedIn News <spammer@spam.com>" must NOT bypass.
    # v6.104.0: the <...> that ENDS the header is the address (mirror of extractEmailAddress()'s
    # lastAngleContent()); the first one may sit inside a display name the sender wrote.
    tail_match = re.search(r'<([^<>]+)>[ \t\r\n]*$', from_field)
    email_match = tail_match or re.search(r'<([^>]+)>', from_field)
    sender_address = (email_match.group(1).strip() if email_match else from_field).lower()
    # Strict domain matching — NOT `domain in sender_address`. Substring
    # matching here was a full detection bypass: "mail@linkedin.com.secure-
    # login.top" and "a@notlinkedin.com" both contain "linkedin.com".
    # Mirror of whitelistEntryForFrom(): only an unambiguous header can be whitelisted, exactly
    # one trailing <addr> or a bare address. Display-name addresses are ignored, never counted.
    lts, gts = from_field.count('<'), from_field.count('>')
    # Explicit ' \t\r\n', never \s or bare strip(): JS and Python disagree on what those cover.
    wl_sender = None
    if lts == 0 and gts == 0:
        if from_field.count('@') == 1:
            bare = re.search(r'([^ \t\r\n<>()]+@[^ \t\r\n<>()]+)', from_field)
            wl_sender = bare.group(1).lower() if bare else None
    elif lts == 1 and gts == 1 and tail_match:
        wl_sender = tail_match.group(1).strip(' \t\r\n').lower()
    # Mirror of whitelistEntryForSender() (v6.124.0): Apple's relay host is a transport, so it
    # does not protect a blacklisted origin, or anything Gmail already filed in Spam.
    relay_unprotected = in_gmail_spam or _blacklist_entry_behind_apple_relay(sender_address) is not None
    for domain in (WHITELISTED_DOMAINS if wl_sender is not None else []):
        if domain == 'privaterelay.appleid.com' and relay_unprotected:
            continue
        if _address_matches_domain(wl_sender, domain):
            return {'bulk_email': has_amazon_ses, 'blacklisted_sender': False, 'blacklisted_sender_domain': False,
                    'clickbait_count': 0, 'fear_mongering': False,
                    'marketing_format': False, 'suspicious_from_name': False,
                    'empty_subject_with_attachment': False,
                    'service_impersonation': False,
                    'brand_mismatched_cta': False,
                    'free_mail_random_local': False,
                    'callback_phishing': False,
                    'self_named_sender': False,
                    'calendar_lure': False,
                    'headline_from_name': False,
                    'attachment_payload_scam': False,
                    'sponsored_ad_template': False,
                    'blacklisted_relay_identity': False,
                    'mill_footer_address': False,
                    'pitch_score': False,
                    'fake_tld_sender': False,
                    'gambling_promo': False,
                    'account_review_lure': False,
                    'matched_patterns': ['whitelisted']}, False, ''

    # Initialize signal accumulators — each detection phase populates one signal
    signals = {
        'bulk_email': has_amazon_ses,
        'blacklisted_sender': False, 'blacklisted_sender_domain': False,
        'clickbait_count': 0,
        'fear_mongering': False,
        'marketing_format': False,
        'suspicious_from_name': False,
        'empty_subject_with_attachment': False,
        'service_impersonation': False,
        'brand_mismatched_cta': False,
        'free_mail_random_local': False,
        'callback_phishing': False,
        'self_named_sender': False,
        'calendar_lure': False,
        'headline_from_name': False,
        'attachment_payload_scam': False,
        'sponsored_ad_template': False,
        'blacklisted_relay_identity': False,
        'mill_footer_address': False,
        'pitch_score': False,
        'fake_tld_sender': False,
        'gambling_promo': False,
        'account_review_lure': False,
        'matched_patterns': []          # Audit trail of which patterns fired
    }

    # Concatenate subject + from for pattern matching (same as the .gs source)
    text_to_check = subject + ' ' + from_field
    from_lower = from_field.lower()

    # ── Signal: Blacklisted sender domain ──────────────────────────────────
    # Substring match against known spam mill domains (one match is enough).
    # Use sender_address (email only, not display name) — mirrors the .gs source.
    # A full-domain entry convicts alone under Rule 1; a dotless (substring) entry
    # still needs bulk (v6.108.0, review of PR #37). Mirrors Signal 1b.
    for domain in BLACKLISTED_DOMAINS:
        if _address_matches_domain(sender_address, domain):
            if not signals['blacklisted_sender']:
                signals['matched_patterns'].append(f'blacklist:{domain}')
            signals['blacklisted_sender'] = True
            if '.' in domain and '@' not in domain:
                signals['blacklisted_sender_domain'] = True
                break
    # Mirror of the Apple-relay block in Signal 1b (v6.120.0): full-domain entries
    # only, against the decoded origin, blacklist only.
    if not signals['blacklisted_sender_domain']:
        domain = _blacklist_entry_behind_apple_relay(sender_address)
        if domain is not None:
            if not signals['blacklisted_sender']:
                signals['matched_patterns'].append(f'blacklist:{domain}')
            signals['blacklisted_sender'] = True
            signals['blacklisted_sender_domain'] = True

    # ── Signal: Suspicious From display name ───────────────────────────────
    # Strip the <email@address> portion, then check the remaining display name
    # for bullet separators (spammer tactic) or excessive length (keyword stuffing)
    display_name = re.sub(r'<[^>]*>$', '', from_field).strip()
    if '•' in display_name or len(display_name) > MAX_DISPLAY_NAME_LENGTH:
        signals['suspicious_from_name'] = True
        signals['matched_patterns'].append('suspicious_from')

    # ── Signal 12: Headline-then-brand From display name (v6.75.0) ─────────
    # "Stop Eating Fruit This Way - (Smart Fund Insiders)". Corroboration only:
    # no rule reads it. Mirrors Signal 12 in Signals.gs.
    _seps = [(display_name.find(f' {ch} '), f' {ch} ') for ch in HEADLINE_NAME_SEPARATORS]
    _seps = [t for t in _seps if t[0] != -1]
    if _seps:
        _at, _sep = min(_seps, key=lambda t: t[0])
        if (len(display_name[:_at].split()) >= 2 and
                display_name[_at + len(_sep):].strip() != ''):
            signals['headline_from_name'] = True
            signals['matched_patterns'].append('headline_from_name')

    # ── Signal 14: Sponsored-ad template (v6.81.0, patterns + relay v6.83.0) ─
    # Convicts on its own (Rule 11, DELETES). Mirrors Signal 14 in Signals.gs:
    # disclaimer, block heading once, credit line twice, plus EITHER the
    # advertiser sentence (strict) or the brand-on-an-ESP-relay sender shape
    # (relay), on the body and then on the tag-stripped HTML. Text is entity-
    # decoded, lower-cased, stripped of zero-width characters and collapsed.
    def _relay_shape():
        sender = sender_address
        at = sender.rfind('@')
        local, sender_host = sender[:at], sender[at + 1:]
        reply = (_header_addresses(_raw_header(raw, 'Reply-To')) or [''])[0]
        reply_host = reply[reply.rfind('@') + 1:]
        return (at > 0 and reply_host.find('.') > 0 and reply_host != sender_host and
                (local == reply_host or local.endswith('.' + reply_host)))
    def _has_ad_template(text):
        t = _normalize_ad_text(text)
        n = [len(p.findall(t)) for p in SPONSORED_AD_PATTERNS]
        if n[0] < 1 or n[2] < 1:
            return False
        # STRICT: advertiser sentence + 2 credits. RELAY: sender shape + 3 credits.
        # STRICT counts the wider credit label (index 4); RELAY keeps the tight one (3).
        return (n[1] >= 1 and n[4] >= 2) or (n[3] >= 3 and _relay_shape())
    # JS stripHtmlTags() collapses /\s+/, which is wider than the ASCII+NBSP class
    # the normaliser above applies; spell the JS \s set out so the HTML path agrees
    # (Python's \s differs: it adds U+001C-1F and U+0085, and lacks U+FEFF).
    _JS_WS = r'[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+'
    if (_has_ad_template(body) or
            _has_ad_template(re.sub(_JS_WS, ' ', re.sub(r'<[^>]*>', ' ', html)).strip()) or
            _has_ad_template(re.sub(r'<[^>]+>', '', html))):
        signals['sponsored_ad_template'] = True
        signals['matched_patterns'].append('sponsored_ad_template')

    # ── Signal 15: Blacklisted brand domain behind an ESP relay (v6.86.0) ───
    # Convicts alone (Rule 12, DELETES like Rule 1). Mirrors Signal 15 in
    # Signals.gs: a Reply-To host on the blacklist AND the relay shape (the From
    # mailbox is, or ends with '.', the Reply-To host, which is not the sending
    # host). EVERY Reply-To address is read (a decoy first is not enough), with no
    # count cap, and a trailing dot and zero-width characters are stripped. Only
    # FULL-DOMAIN blacklist entries count (a dotless one has host-substring semantics). The Python blacklist is the source
    # defaults; JS also merges user-added Script Properties domains.
    _rat = sender_address.rfind('@')
    if _rat > 0:
        _rlocal = sender_address[:_rat]
        _rhost = sender_address[_rat + 1:].rstrip('.')
        _rlu = bool(_raw_header(raw, 'List-Unsubscribe'))
        _rshared = _is_shared_sender_host(_rhost)
        _rpersona = _persona_name_key(from_field)
        _rreply_persona = _persona_name_key(_raw_header(raw, 'Reply-To'))
        for _rt in _header_addresses(_raw_header(raw, 'Reply-To')):
            _rt = re.sub('[\u200b-\u200d\u2060\ufeff]', '', _rt).rstrip('.')
            _rh = _rt[_rt.rfind('@') + 1:]
            if _rh.find('.') <= 0 or _rh == _rhost:
                continue
            # relay mailbox shape, or (v6.118.0) BURNER: List-Unsubscribe mail from a
            # non-shared host on a different registrable root, the same persona name on
            # From and Reply-To, and a SOURCE blacklist entry (see Signals.gs).
            _relay = _rlocal == _rh or _rlocal.endswith('.' + _rh)
            _burner = (not _relay and _rlu and not _rshared and len(_rpersona) >= 4 and
                       _rpersona == _rreply_persona and
                       _registrable_root(_rh) != _registrable_root(_rhost))
            if not _relay and not _burner:
                continue
            # The Python blacklist IS the source defaults, so both shapes read the same list.
            if any(_address_matches_domain(_rt, d) for d in BLACKLISTED_DOMAINS
                   if '.' in d and '@' not in d):   # full domains only (see Signals.gs)
                signals['blacklisted_relay_identity'] = True
                signals['matched_patterns'].append('blacklisted_relay_identity')
                break

    # ── Signal 16: Known mill footer address (v6.98.0) ──────────────────────
    # DELETES (Rule 13, v6.100.0). Mirrors Signal 16 in Signals.gs: a MILL_POSTAL_NEEDLES
    # address in the text the SENDER wrote (quoted lines and everything after a
    # forwarded/original-message marker removed), AND a List-Unsubscribe header.
    if _raw_header(raw, 'List-Unsubscribe'):
        _authored = ' ' + _fold_ad_text(_strip_quoted_and_forwarded(body)) + ' '
        if any(' ' + _n + ' ' in _authored for _n in MILL_POSTAL_NEEDLES) or \
                _mill_promo_credit(_strip_quoted_and_forwarded(body)):
            signals['mill_footer_address'] = True
            signals['matched_patterns'].append('mill_footer_address')

    # ── Signal 17: Finance-pitch score (v6.99.0) ────────────────────────────
    # DELETES (Rule 14, v6.100.0). Mirrors Signal 17 in Signals.gs: List-Unsubscribe present AND
    # the word/link-host score of subject + body reaches BAYES_QUARANTINE_SCORE.
    if BAYES_RULE_ENABLED and _raw_header(raw, 'List-Unsubscribe') and \
            _bayes_score(_bayes_tokens(subject, body, True)) >= BAYES_QUARANTINE_SCORE:
        signals['pitch_score'] = True
        signals['matched_patterns'].append('pitch_score')

    # ── Signal 18: Sender on a TLD that does not exist (v6.110.0) ───────────
    # Spam-folder corroboration only. Mirrors Signal 18 / fakeTldSender() in the .gs source.
    if _fake_tld_sender(from_field, raw, SIGNAL18_FROZEN_NOW_MS):
        signals['fake_tld_sender'] = True
        signals['matched_patterns'].append('fake_tld_sender')

    # ── Signal 19: Casino-affiliate offer (v6.121.0) ─────────────────────────
    # Spam-folder corroboration only. Mirrors Signal 19 in Signals.gs: the offer AND the
    # wagering/responsible-gambling terms in one view (plain body, or tags-as-spaces HTML).
    if _is_gambling_promo(body) or _is_gambling_promo(_strip_html_view(html)):
        signals['gambling_promo'] = True
        signals['matched_patterns'].append('gambling_promo')

    # ── Signal 20: Fake account-review notice (v6.122.0) ─────────────────────
    # Spam-folder corroboration only. Mirrors Signal 20 in Signals.gs.
    _lure_host = sender_address[sender_address.rfind('@') + 1:]
    if any(_is_account_review_lure(display_name, _lure_host, v) for v in (body, _strip_html_view(html))):
        signals['account_review_lure'] = True
        signals['matched_patterns'].append('account_review_lure')

    # ── Signal: Clickbait pattern count ────────────────────────────────────
    # Each matching pattern increments the counter independently — this allows
    # Rule 2 (bulk + 2 clickbait) and Rule 4 (3+ clickbait alone) to trigger
    for i, pattern in enumerate(CLICKBAIT_PATTERNS):
        if pattern.search(text_to_check):
            signals['clickbait_count'] += 1
            signals['matched_patterns'].append(f'clickbait[{i}]')

    # ── Signal: Body crypto scam patterns ──────────────────────────────────
    # High-confidence terms checked against body only. Each match increments
    # clickbait_count (same pool) — supports Rule 4 on non-bulk senders.
    for i, pattern in enumerate(BODY_CRYPTO_PATTERNS):
        if pattern.search(body):
            signals['clickbait_count'] += 1
            signals['matched_patterns'].append(f'body_crypto[{i}]')

    # ── Signal: Body fear patterns ─────────────────────────────────────────
    # Phishing-specific conditional-fear phrases in body ("could be compromised").
    # Each match increments clickbait_count (same pool as BODY_CRYPTO).
    for i, pattern in enumerate(BODY_FEAR_PATTERNS):
        if pattern.search(body):
            signals['clickbait_count'] += 1
            signals['matched_patterns'].append(f'body_fear[{i}]')

    # ── Signal: Reward-survey scam disclaimer in body ──────────────────────
    # Mirrors Signal 2e: one template, so +1 at most — break after first match.
    for i, pattern in enumerate(BODY_SURVEY_SCAM_PATTERNS):
        if pattern.search(body):
            signals['clickbait_count'] += 1
            signals['matched_patterns'].append(f'body_survey_scam[{i}]')
            break

    # ── Signal: Forged sender headers (mirrors Signal 2f) ──────────────────
    # +1 at most: a Date header that is not a date, a random-case domain, or a
    # random-case Content-Transfer-Encoding token in any MIME part.
    date_header = _raw_header(raw, 'Date')
    from_domain = re.search(r'@([A-Za-z0-9.-]+)[^@]*$', from_field or '')
    # Only the top header block and blocks opening right after a "--boundary"
    # line; skipped for mail from the recipient's own mailbox.
    _random_encoding = False
    _own_enc = (_header_mailboxes(_raw_header(raw, 'Delivered-To')) +
                _header_mailboxes(_raw_header(raw, 'To')))
    if _canonical_mailbox(sender_address) not in _own_enc:
        _in_headers = True
        _prefix = 'content-transfer-encoding:'
        for _line in (raw or '')[:MAX_RAW_SCAN_CHARS].replace('\r\n', '\n').split('\n'):
            if _line == '':
                _in_headers = False
                continue
            if _line[:2] == '--':
                _in_headers = True
                continue
            if _in_headers and _line[:len(_prefix)].lower() == _prefix:
                _token = re.split(r'[ \t;(]', re.sub(r'^[ \t]+', '', _line[len(_prefix):]))[0]
                if _has_random_case_label(_token):
                    _random_encoding = True
                    break
    if ((date_header is not None and not RFC5322_DATE_PATTERN.search(date_header)) or
            (from_domain and _has_random_case_label(from_domain.group(1))) or
            _random_encoding):
        signals['clickbait_count'] += 1
        signals['matched_patterns'].append('forged_sender_headers')

    # ── Signal: Recipient address used as a name (mirrors Signal 2g) ───────
    # The full address is removed first — Google Calendar appends it to every
    # invite subject, and an address is not the local part used as a name.
    # Also the From display name, whole, dots removed (a space never matches), equal to the
    # recipient's local part (Delivered-To only; To feeds the not-yourself
    # guard) after cutting @domain and +tag, from a sender who is not one
    # of the recipient's own mailboxes. +1 at most across both fields.
    _to_header = _raw_header(raw, 'To') or ''
    to_addr = re.search(r'([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+)', _to_header)
    _address_as_name = False
    if to_addr and len(to_addr.group(1)) >= 5:
        _local = to_addr.group(1).lower()
        _subj = (subject or '').lower().replace(_local + '@' + to_addr.group(2).lower(), ' ')
        _address_as_name = _local in _subj
    if not _address_as_name:
        _lt = from_field.find('<')
        _from_name = '' if _lt == -1 else re.sub(
            '[\u00AD\u200B-\u200F\u2060\uFEFF"]', '', from_field[:_lt]).strip(' \t').lower()
        _from_name = _from_name.split('@')[0].split('+')[0].replace('.', '')
        _delivered = _header_mailboxes(_raw_header(raw, 'Delivered-To'))
        _own = _delivered + _header_mailboxes(_to_header)
        _sender_local_flat = sender_address[:sender_address.rfind('@')].replace('.', '')
        _address_as_name = (len(_from_name) >= 5 and
                            _canonical_mailbox(sender_address) not in _own and
                            _from_name not in _sender_local_flat and
                            any(m[:m.rfind('@')].replace('.', '') == _from_name for m in _delivered))
    if _address_as_name:
        signals['clickbait_count'] += 1
        signals['matched_patterns'].append('recipient_address_as_name')

    # ── Signal: Unicode obfuscation in body ────────────────────────────────
    # Cyrillic/Greek/fullwidth/math-alphanumeric characters hidden in body
    # anchors while the subject stays clean. Break after the first match: all
    # patterns detect the same technique, so counting them independently would
    # over-inflate clickbait_count. Mirrors Signal 2d in the .gs source.
    #
    # This block was MISSING from the harness entirely (added with the v6.42.0
    # brand-CTA work). BODY_UNICODE_PATTERNS shipped in v6.39.0 and was applied
    # in production but never loaded here, so clickbait_count could read one
    # lower in Python than in GAS — ham could pass CI while production
    # false-positived, and vice versa. The single-source-of-truth property was
    # silently broken for three releases.
    for i, pattern in enumerate(BODY_UNICODE_PATTERNS):
        if pattern.search(body):
            signals['clickbait_count'] += 1
            signals['matched_patterns'].append(f'body_unicode[{i}]')
            break

    # ── Signal: Fear-mongering (boolean, first match wins) ─────────────────
    # Only need to know if fear is present, not how many patterns match
    for i, pattern in enumerate(FEAR_PATTERNS):
        if pattern.search(text_to_check):
            signals['fear_mongering'] = True
            signals['matched_patterns'].append(f'fear[{i}]')
            break

    # ── Signal: Marketing sender format ────────────────────────────────────
    # Checked against From only (not subject) — detects spammy name formatting
    for pattern in MARKETING_PATTERNS:
        if pattern.search(from_field):
            signals['marketing_format'] = True
            signals['matched_patterns'].append('marketing')
            break

    # ── Signal: Empty subject + attachment ─────────────────────────────────
    # Payload delivery scams hide scam content inside attached files (Excel,
    # PDF) and leave the subject and body empty to evade text-pattern rules.
    if subject.strip() == '' and has_attachment:
        signals['empty_subject_with_attachment'] = True
        signals['matched_patterns'].append('empty_subject_attachment')

    # ── Signal: Service impersonation phishing ──────────────────────────────
    # Cloud service share notifications only come from the service's own domain.
    # A "Document shared with you" from ywammaui.org is 100% phishing.
    matches_service_subject = any(p.search(subject) for p in IMPERSONATION_SUBJECT_PATTERNS)
    if matches_service_subject:
        from_trusted = any(
            sender_address.endswith('@' + d) or sender_address.endswith('.' + d)
            for d in CLOUD_SERVICE_DOMAINS
        )
        if not from_trusted:
            signals['service_impersonation'] = True
            signals['matched_patterns'].append('service_impersonation')

    # ── Signal: Free-mail sender with a machine-generated local part ───────
    # Never decisive on its own — real people have digits in their addresses.
    # It exists to CORROBORATE an existing spam verdict in the Spam folder,
    # where Gmail has already judged the message. Mirrors Signal 8.
    _at = sender_address.rfind('@')
    if _at > 0:
        _local = sender_address[:_at]
        _host = sender_address[_at + 1:]
        if any(_host_matches_domain(_host, d) for d in FREE_MAIL_DOMAINS) and \
           any(p.search(_local) for p in RANDOM_LOCAL_PART_PATTERNS):
            signals['free_mail_random_local'] = True
            signals['matched_patterns'].append('free_mail_random_local')

    # ── Signal: Free-mail sender using the recipient's own name ────────────
    # Mirrors Signal 10. Runs before the callback block, which reads it.
    # Names from the DECODED From/To; two words of 2+ chars; sender not one of
    # the recipient's mailboxes (canonical form, To/Cc/Delivered-To); no 3+
    # letter name word in the sender's local part. _self_named_loose (every
    # name word among the To name / the local-part words of the recipient's own
    # mailbox) feeds only the callback block. Whether a loose-only callback
    # corroborates (_callbackLooseOnly) is JS-only meta, pinned by
    # test_disposition.js — this mirror does not model corroboration.
    _host = sender_address[_at + 1:] if _at > 0 else ''
    _is_throwaway = _at > 0 and (
        any(_host_matches_domain(_host, d) for d in FREE_MAIL_DOMAINS) or
        any(_host_matches_domain(_host, d) for d in THROWAWAY_TENANT_DOMAINS))
    _self_named_loose = False
    if _is_throwaway:
        _from_name = _header_display_name(RFC2822_QUOTED_NAME.sub(r'\1\2', from_field))
        _to_header = _decoded_to(raw)[:MAX_INPUT_CHARS]   # sanitizeInput() cap
        _delivered_to = _raw_header(raw, 'Delivered-To')
        _words = [w for w in _from_name.split(' ') if len(w) >= 2]
        _own = (_header_mailboxes(_to_header) +
                _header_mailboxes(_raw_header(raw, 'Cc')) +
                _header_mailboxes(_delivered_to))
        _sender_local = sender_address[:_at]
        if (len(_words) >= 2 and
                _canonical_mailbox(sender_address) not in _own and
                not any(len(w) >= 3 and w in _sender_local for w in _words)):
            _to_name = _header_display_name(_to_header)
            if _from_name == _to_name:
                signals['self_named_sender'] = True
                signals['matched_patterns'].append('self_named_sender')
            # Local-part words from the recipient's OWN mailbox only.
            _delivered = _header_addresses(_delivered_to)
            _delivered_canon = [_canonical_mailbox(a) for a in _delivered]
            _own_to = [a for a in _header_addresses(_to_header)
                       if _canonical_mailbox(a) in _delivered_canon]
            _recipient_words = _to_name.split(' ') + _local_part_words(_delivered + _own_to)
            _self_named_loose = (signals['self_named_sender'] or
                                 all(w in _recipient_words for w in _words))

    # ── Signal: Callback phishing (the payload is a phone number) ──────────
    # Mirrors Signal 9. Four conditions, all required: a free-mail sender, an
    # impersonated brand (or the recipient's own name, Signal 10), billing
    # language, and a phone number. The class it
    # closes carries no links and no urgency vocabulary, so every other signal
    # scores it zero — see the raju47326yu Norton scam of 2026-09-17.
    #
    # Mirrored here so the 22-file ham corpus actually exercises it. The Node
    # suite proves the shipped JS behaviour; this proves it does not fire on
    # legitimate mail. Keep the two in step — Option B covers the pattern
    # CONSTANTS above, not this logic.
    if _is_throwaway:
        _scan = (subject + ' ' + body)[:MAX_RAW_SCAN_CHARS].lower()
        _phone = _deobfuscate_phone_text(_scan)
        if (any(b in _scan for b in IMPERSONATED_SUPPORT_BRANDS) or
                _self_named_loose) and \
           (CALLBACK_PHONE_PATTERN.search(_phone) or TOLL_FREE_DIGIT_RUN.search(_phone)) and \
           any(p.search(_scan) for p in BILLING_LANGUAGE_PATTERNS):
            signals['callback_phishing'] = True
            signals['matched_patterns'].append('callback_phishing')

    # ── Signal: Voicemail lure in an unknown-sender calendar invite ────────
    # Mirrors Signal 11: real invite (text/calendar part) + Google's "Invitation
    # from an unknown sender:" marker + a lure IN THE TITLE + an off-domain
    # link (after unwrapping google.com/url). No phone-number payload.
    _marker = re.match(r'invitation from an unknown sender:(.*)$', subject or '', re.I | re.S)
    if (_marker and
            re.search(r'^content-type:[ \t]*text/calendar', raw or '', re.I | re.M) and
            any(p.search(_marker.group(1)) for p in CALENDAR_LURE_PATTERNS)):
        _sh = sender_address[_at + 1:] if _at > 0 else ''
        _off = False
        for _a in _extract_anchors(html):
            _h = _extract_url_host(_unwrap_google_redirect(_a['href']))
            if (_h and not (_sh and _host_matches_domain(_h, _sh)) and
                    not any(_host_matches_domain(_h, d) for d in CALENDAR_SAFE_LINK_DOMAINS)):
                _off = True
                break
        if _off:
            signals['calendar_lure'] = True
            signals['matched_patterns'].append('calendar_lure')

    # ── Signal 13: Attachment-payload note from free mail (v6.77.0) ────────
    # Mirrors Signal 13 in Signals.gs. Corroboration only: no rule reads it.
    # has_attachment here means "a part with a filename"; JS getAttachments()
    # also counts inline images. Harmless: the Bcc and ALL-CAPS gates decide.
    # Length is UTF-16 units, like JS body.length: len() counts code points,
    # which differs for astral characters. Trimmed because the plain-body path
    # trims; JS does not trim the HTML-stripped fallback (off by whitespace only).
    _body16 = len(body.strip().encode('utf-16-le', 'surrogatepass')) // 2
    if (_at > 0 and has_attachment and
            any(_host_matches_domain(sender_address[_at + 1:], d) for d in FREE_MAIL_DOMAINS) and
            _body16 <= _gs['LIMITS']['attachmentNoteMaxChars'] and
            'http' not in body.lower() and 'www.' not in body.lower()):
        _deliv = _header_mailboxes(_raw_header(raw, 'Delivered-To'))
        _named = (_header_mailboxes(_decoded_to(raw)[:MAX_INPUT_CHARS]) +
                  _header_mailboxes(_raw_header(raw, 'Cc')))
        _letters = [c for c in body if c.lower() != c.upper()]
        _upper = sum(1 for c in _letters if c == c.upper())
        if (_deliv and not any(m in _named for m in _deliv) and
                len(_letters) >= 40 and _upper >= len(_letters) * 0.7):
            signals['attachment_payload_scam'] = True
            signals['matched_patterns'].append('attachment_payload_scam')

    # ── Signal: Brand-mismatched CTA phishing ──────────────────────────────
    # A button naming DocuSign/Adobe Sign/SharePoint whose href the brand does
    # not control. The only signal that reads the LINK GRAPH rather than
    # sender-side vocabulary — which is how it reaches phishing that carries no
    # clickbait, no urgency and a valid DKIM signature for its own domain.
    if _has_brand_mismatched_cta(html, sender_address):
        signals['brand_mismatched_cta'] = True
        signals['matched_patterns'].append('brand_mismatched_cta')

    # ── Decision Logic (12 rules, evaluated in priority order) ──────────────
    #
    # The rules cascade in priority order, Rule 1 first.
    # Only one rule can fire per email. This matches the .gs source exactly.
    is_spam = False
    rule = ''

    # Rule 1: blacklisted sender = definitive spam. A full-domain entry needs no
    # bulk (v6.108.0); a dotless substring entry still does.
    if signals['blacklisted_sender'] and (signals['bulk_email'] or signals['blacklisted_sender_domain']):
        is_spam = True
        rule = 'RULE 1: Blacklisted sender'

    # Rule 2: Bulk email + 2+ clickbait patterns = spam
    #   Rationale: Legitimate bulk senders rarely use multiple clickbait tactics
    elif signals['bulk_email'] and signals['clickbait_count'] >= 2:
        is_spam = True
        rule = 'RULE 2: Bulk + 2+ clickbait'

    else:
        # Rule 3: Bulk email + 2+ distinct spam behaviors = spam
        #   Rationale: Two independent spam signals from a bulk sender is strong
        #   evidence — very unlikely to both fire on a legitimate email
        behavior_count = 0
        if signals['clickbait_count'] >= 1:
            behavior_count += 1
        if signals['fear_mongering']:
            behavior_count += 1
        if signals['marketing_format']:
            behavior_count += 1
        if signals['suspicious_from_name']:
            behavior_count += 1

        if signals['bulk_email'] and behavior_count >= 2:
            is_spam = True
            rule = 'RULE 3: Bulk + 2+ behaviors'

        # Rule 4: Extreme clickbait alone (no bulk email required)
        #   Rationale: 3+ clickbait hits is so anomalous that even non-bulk
        #   senders are almost certainly spam (catches direct-send spam)
        elif signals['clickbait_count'] >= 3:
            is_spam = True
            rule = 'RULE 4: Extreme clickbait'

        # Rule 5: Empty subject + attachment = payload delivery scam
        #   Rationale: Legitimate email virtually never has an empty subject
        #   and an attachment together — this is the fingerprint of file-based
        #   scams that bypass text-pattern detection entirely.
        elif signals['empty_subject_with_attachment']:
            is_spam = True
            rule = 'RULE 5: Empty subject with attachment'

        # Rule 6: Service impersonation phishing (no bulk email required)
        #   Rationale: Cloud service notifications (Google Docs, OneDrive, etc.)
        #   always come from the service's own domain. Any other sender using
        #   these subject templates is phishing via a compromised account.
        elif signals['service_impersonation']:
            is_spam = True
            rule = 'RULE 6: Service impersonation phishing'

        # Rule 7: Brand-mismatched CTA phishing (no bulk email required)
        #   Rationale: a CTA naming a document brand that resolves to a host
        #   the brand does not control has no legitimate form. Click-trackers,
        #   link-wrappers and sender-aligned hosts are already exempted inside
        #   the signal, so what reaches here is an unexplained mismatch.
        elif signals['brand_mismatched_cta']:
            is_spam = True
            rule = 'RULE 7: Brand-mismatched CTA phishing'

        # Rule 8: Free-mail machine-generated sender + 2+ spam behaviors
        #   Rationale: Rules 1-3 all require bulk infrastructure, so a
        #   direct-send advance-fee scam from a throwaway free-mail account
        #   slipped through entirely. freeMailRandomLocal is a narrow gate —
        #   0 of 22 ham examples — and two further behaviours are required.
        elif signals['free_mail_random_local'] and behavior_count >= 2:
            is_spam = True
            rule = 'RULE 8: Free-mail machine-generated sender + behaviors'

        # Rule 9: Callback phishing — fake brand invoice from free mail whose
        #   payload is a phone number. No bulk prerequisite and no link
        #   needed, because this class has neither. Quarantines rather than
        #   deletes in production (Rule 9 is absent from DESTRUCTIVE_RULES).
        elif signals['callback_phishing']:
            is_spam = True
            rule = 'RULE 9: Callback phishing'

        # Rule 10: Voicemail lure in an unknown-sender calendar invite. DELETES
        #   in production (in DESTRUCTIVE_RULES, v6.71.0).
        elif signals['calendar_lure']:
            is_spam = True
            rule = 'RULE 10: Calendar voicemail lure'

        # Rule 11: Sponsored-ad template. DELETES in production (in
        #   DESTRUCTIVE_RULES, v6.80.0; re-based on the template in v6.81.0).
        elif signals['sponsored_ad_template']:
            is_spam = True
            rule = 'RULE 11: Sponsored-ad template'

        # Rule 12: a blacklisted brand domain behind an ESP relay. DELETES in
        #   production (in DESTRUCTIVE_RULES, v6.86.0), like Rule 1.
        elif signals['blacklisted_relay_identity']:
            is_spam = True
            rule = 'RULE 12: Blacklisted brand behind an ESP relay'

        # Rule 13: a known mill footer address on bulk-marked mail. DELETES in production
        #   (in DESTRUCTIVE_RULES, v6.100.0; it quarantined in v6.98.0 and v6.99.0).
        elif signals['mill_footer_address']:
            is_spam = True
            rule = 'RULE 13: Known mill footer address'

        # Rule 14: a finance-pitch score over the threshold on List-Unsubscribe mail.
        #   DELETES in production (in DESTRUCTIVE_RULES, v6.100.0; quarantined in v6.99.0), and only
        #   when the sender has no history with the user (analyzeMessage(), not mirrored).
        elif signals['pitch_score']:
            is_spam = True
            rule = 'RULE 14: Finance-pitch score'

    return signals, is_spam, rule


# =============================================================================
# Phase 0: Parser Self-Tests
# =============================================================================

def run_parser_tests():
    """
    Unit-test the JS→Python parser functions before running detection tests.

    Catches parser bugs early so failures are diagnosed as "parser broken"
    rather than "detection broken". Each check() call asserts a specific
    expected output from a single parser function.

    Returns True if all assertions pass, False (with printed failures) if any fail.
    """
    failures = []

    def check(desc, got, expected):
        if got != expected:
            failures.append(f'  {desc}\n    expected {expected!r}\n    got      {got!r}')

    # ── _parse_js_regex_literal ─────────────────────────────────────────────
    check('basic pattern + flag',       _parse_js_regex_literal('  /foo/i,'),      ('foo', 'i'))
    check('multiple flags',             _parse_js_regex_literal('/bar/im'),         ('bar', 'im'))
    check('no flags',                   _parse_js_regex_literal('/baz/,'),          ('baz', ''))
    check('escaped slash in pattern',   _parse_js_regex_literal(r'/foo\/bar/'),     (r'foo\/bar', ''))
    check('comment line → None',        _parse_js_regex_literal('// comment'),      None)
    check('blank line → None',         _parse_js_regex_literal(''),                None)
    check('closing bracket → None',    _parse_js_regex_literal(']);'),             None)

    # ── _js_flags_to_python ─────────────────────────────────────────────────
    check('empty flags → 0',            _js_flags_to_python(''),                   0)
    check('i → IGNORECASE',             _js_flags_to_python('i'),                  re.IGNORECASE)
    check('im → IGNORECASE|MULTILINE',  _js_flags_to_python('im'),                 re.IGNORECASE | re.MULTILINE)
    check('ims → all three',            _js_flags_to_python('ims'),                re.IGNORECASE | re.MULTILINE | re.DOTALL)

    for bad in ('g', 'u', 'y', 'z'):
        try:
            _js_flags_to_python(bad)
            failures.append(f'  _js_flags_to_python({bad!r}) should raise ValueError')
        except ValueError:
            pass  # Expected

    # ── _js_pattern_to_python ──────────────────────────────────────────────
    converted = _js_pattern_to_python(r'\uD835foo')
    if r'[\U0001D400-\U0001D7FF]' not in converted:
        failures.append(f'  \\uD835 not converted: {converted!r}')
    check('passthrough — char class',     _js_pattern_to_python('[a-z]'),          '[a-z]')
    check('passthrough — word boundary',  _js_pattern_to_python(r'\bword\b'),      r'\bword\b')

    # ── _extract_bracket_content ────────────────────────────────────────────
    # Basic string array
    src = "const FOO = Object.freeze([\n  'a',\n  'b'\n]);"
    content = _extract_bracket_content(src, 'const FOO = Object.freeze([')
    if "'a'" not in content or "'b'" not in content:
        failures.append(f"  basic string array extraction: {content!r}")

    # Regex array with character classes — the key regression test.
    # A naive depth-counter sees /[a-z]/ as opening a nested bracket level,
    # which causes it to stop at the wrong ] and return truncated content.
    src2 = "const BAR = Object.freeze([\n  /[a-z]/i,\n  /[0-9]+/\n]);"
    content2 = _extract_bracket_content(src2, 'const BAR = Object.freeze([')
    if '/[a-z]/i,' not in content2 or '/[0-9]+/' not in content2:
        failures.append(f"  regex with character classes truncated: {content2!r}")

    # Marker not found → ValueError
    try:
        _extract_bracket_content('const OTHER = []', 'const MISSING = Object.freeze([')
        failures.append('  missing marker should raise ValueError')
    except ValueError:
        pass  # Expected

    # ── _strip_js_comments ─────────────────────────────────────────────────
    # An apostrophe in a prose comment must not affect quoted-string
    # extraction. This is the exact shape that silently corrupted
    # LINK_WRAPPER_DOMAINS into 46 punctuation fragments.
    src_apos = ("  // Email service providers' click tracking\n"
                "  'sendgrid.net', 'awstrack.me'\n")
    got_apos = _extract_quoted_strings(src_apos, 'TEST')
    if got_apos != ['sendgrid.net', 'awstrack.me']:
        failures.append(f"  apostrophe in comment corrupted extraction: {got_apos!r}")

    # A // sequence INSIDE a string literal must survive comment stripping.
    if _strip_js_comments("""x = 'https://a.com'; // note""").strip() != "x = 'https://a.com';":
        failures.append('  // inside a string literal was stripped as a comment')

    # Block comments too.
    if _extract_quoted_strings("/* don't */ 'a.com'", 'TEST') != ['a.com']:
        failures.append('  block comment with apostrophe corrupted extraction')

    # Whitespace-bearing entries must raise rather than load silently.
    try:
        _extract_quoted_strings("' bad entry '", 'TEST')
        failures.append('  whitespace-bearing entry should raise ValueError')
    except ValueError:
        pass  # Expected

    # allow_spaces=True is for natural-language phrase arrays
    # (IMPERSONATED_SUPPORT_BRANDS holds 'geek squad'). It must relax ONLY the
    # space rule — the symptoms of a desynchronized parse still have to fail,
    # or the exemption becomes a blanket one and the guard stops guarding.
    if _extract_quoted_strings("'geek squad', 'best buy'", 'TEST',
                               allow_spaces=True) != ['geek squad', 'best buy']:
        failures.append('  allow_spaces rejected a legitimate multi-word brand')
    for bad_src, why in (("'a,b'", 'comma'), ("'a\nb'", 'newline')):
        try:
            _extract_quoted_strings(bad_src, 'TEST', allow_spaces=True)
            failures.append(f'  allow_spaces should still reject a {why}')
        except ValueError:
            pass  # Expected

    # ── _load_object_of_string_arrays ──────────────────────────────────────
    src3 = ("const MAP = Object.freeze({\n"
            "  docusign:    Object.freeze(['docusign.net', 'docusign.com']),\n"
            "  adobesign: Object.freeze(['adobesign.com'])\n"
            "});")
    got3 = _load_object_of_string_arrays(src3, 'MAP')
    if sorted(got3) != ['adobesign', 'docusign']:
        failures.append(f'  object-of-arrays keys: {sorted(got3)!r}')
    if got3.get('docusign') != ['docusign.net', 'docusign.com']:
        failures.append(f'  object-of-arrays values: {got3.get("docusign")!r}')

    # DEFAULT_DOMAINS must round-trip identically through the generic loader —
    # the guard that replacing its two hardcoded markers changed nothing.
    _dd = _load_object_of_string_arrays(_GS_SOURCE,
                                        'DEFAULT_DOMAINS')
    if _dd.get('legitimate') != WHITELISTED_DOMAINS:
        failures.append('  DEFAULT_DOMAINS.legitimate differs via generic loader')
    if _dd.get('suspicious') != BLACKLISTED_DOMAINS:
        failures.append('  DEFAULT_DOMAINS.suspicious differs via generic loader')

    # ── BRAND_CTA_DOMAINS shape contract ───────────────────────────────────
    # Anchor text is normalized to [a-z0-9] before matching, so a key holding a
    # space or capital could never match anything. Enforce mechanically rather
    # than trusting a comment.
    if not BRAND_CTA_DOMAINS:
        failures.append('  BRAND_CTA_DOMAINS is empty')
    bad_keys = [k for k in BRAND_CTA_DOMAINS if not re.fullmatch(r'[a-z0-9]+', k)]
    if bad_keys:
        failures.append(f'  brand keys must be [a-z0-9]+ only: {bad_keys!r}')
    bad_doms = [d for ds in BRAND_CTA_DOMAINS.values() for d in ds
                if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', d)]
    if bad_doms:
        failures.append(f'  brand domains must be bare hostnames: {bad_doms!r}')

    # Wrapper domains and tracker labels must be bare too — a scheme or path
    # here would silently never match a host from extractUrlHost().
    bad_wrap = [d for d in LINK_WRAPPER_DOMAINS
                if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', d)]
    if bad_wrap:
        failures.append(f'  LINK_WRAPPER_DOMAINS must be bare hostnames: {bad_wrap!r}')
    bad_lab = [l for l in TRACKER_LABELS if not re.fullmatch(r'[a-z0-9-]+', l)]
    if bad_lab:
        failures.append(f'  TRACKER_LABELS must be single labels: {bad_lab!r}')

    # ── The two manifest readers must agree, byte for byte ──────────────────
    #
    # THE load-bearing invariant of the source manifest. scripts/sources.js
    # feeds the three Node suites and the deploy-time syntax lint; this file's
    # scripts/sources.py feeds the parser above and the version checks. If they
    # ever disagree about WHICH files, in WHAT order, joined by WHAT separator,
    # then CI is proving things about two different programs and the parity
    # check in Phase 7 is comparing a JS build to a Python build of different
    # source — while reporting green.
    #
    # Asserted rather than documented because the prose version could not fail:
    # with a single-file manifest the order and the separator are unexercised,
    # so the moment a second file lands is the moment this starts mattering and
    # also the moment nothing would have noticed. Reversing the join order in
    # sources.js left all five suites green.
    #
    # Node is already a hard dependency here — Phase 7 shells out to
    # parity_signals.js — so this costs one extra subprocess.
    # NOTE: capture_output + an explicit .decode('utf-8'), deliberately NOT
    # text=True. Text mode opens the pipe with universal newlines and rewrites
    # CRLF to LF in the subprocess output — which would hide exactly the line-
    # ending drift this assertion exists to catch. run_parity_tests() below
    # uses text=True because it is reading JSON, where that does not matter.
    # Do not "make them consistent".
    try:
        _js_concat = subprocess.run(
            ['node', '-e',
             'process.stdout.write(require(process.argv[1]).concatSource())',
             str(Path(__file__).parent.parent / 'scripts' / 'sources.js')],
            capture_output=True, check=True, timeout=60).stdout.decode('utf-8')
        if _js_concat != _GS_SOURCE:
            failures.append(
                f'  sources.js and sources.py disagree about the Apps Script '
                f'source\n    sources.js: {len(_js_concat)} chars\n'
                f'    sources.py: {len(_GS_SOURCE)} chars\n'
                f'    files: {", ".join(_sources.source_names())}')
    except subprocess.TimeoutExpired:
        failures.append('  sources.js timed out while reading the manifest')
    except subprocess.CalledProcessError as _e:
        failures.append(f'  sources.js failed to load the manifest: '
                        f'{_e.stderr.decode("utf-8", "replace").strip()[:300]}')
    except UnicodeDecodeError as _e:
        failures.append(f'  sources.js emitted bytes that are not UTF-8: {_e}')
    except OSError as _e:
        # FileNotFoundError (no node) is an OSError, as are PermissionError and
        # a shim on PATH that is not executable. All of them mean "could not
        # check", which must read as a failure row rather than a traceback.
        failures.append(f'  could not run node to verify the two source '
                        f'manifest readers agree: {_e}')

    if failures:
        print('❌ PARSER SELF-TESTS FAILED:')
        for msg in failures:
            print(msg)
        return False

    print('✅ All parser self-tests passed')
    return True


# =============================================================================
# Test: Gmail API Method Validation
# =============================================================================

def validate_api_methods():
    """
    Static-analyze the Apps Script source to verify all Gmail API calls are real.

    Reads every file in sources.json and regex-matches Gmail.Users.Messages.xxx(),
    Gmail.Users.Threads.xxx(), etc. call. Each method name is checked against
    GMAIL_API_METHODS. This catches nonexistent methods (e.g., remove(),
    delete_(), delete()) that would compile fine in Apps Script but throw
    TypeError at runtime.

    Checks both dot notation (Gmail.Users.Messages.get()) and bracket notation
    (Gmail.Users.Messages['batchDelete']()) since the codebase uses both.

    Returns:
        List of error strings. Empty list means all methods are valid.
    """
    source = _GS_SOURCE

    errors = []
    for api_object, valid_methods in GMAIL_API_METHODS.items():
        # Build regex for dot notation: Gmail.Users.Messages.methodName(
        dot_pattern = re.compile(re.escape(api_object) + r'\.(\w+)\s*\(')
        # Build regex for bracket notation: Gmail.Users.Messages['methodName'](
        bracket_pattern = re.compile(re.escape(api_object) + r"\['(\w+)'\]\s*\(")

        # Scan source for both notation styles
        for pattern in [dot_pattern, bracket_pattern]:
            for match in pattern.finditer(source):
                method = match.group(1)
                if method not in valid_methods:
                    # Report line number for easy debugging
                    line_num = source[:match.start()].count('\n') + 1
                    errors.append(f"  Line {line_num}: {api_object}.{method}() is NOT a valid method")
                    errors.append(f"    Valid methods: {', '.join(sorted(valid_methods))}")

    return errors


# =============================================================================
# Test: Spam Detection
# =============================================================================

def run_spam_tests(spam_dir, label='Spam'):
    """
    Test that every .eml in spam_dir is correctly detected as spam.

    Iterates over all .eml files alphabetically, runs analyze_email() on each,
    and expects a spam verdict. Prints per-file results with the triggering
    rule and signal summary for visibility in CI logs.

    A failure here means the detection engine missed a real spam email — the
    patterns or rules need tightening.

    Args:
        spam_dir: Path to directory containing spam .eml files.
        label:    Display label for the test phase header (e.g. 'Spam', 'Scam').

    Returns:
        Tuple of (passed, failed, failures) where:
            - passed:   Count of correctly detected spam emails
            - failed:   Count of missed spam emails (false negatives)
            - failures: List of dicts with details for each missed email
    """
    # Collect and sort .eml files for deterministic ordering across platforms
    files = sorted([f for f in spam_dir.iterdir() if f.suffix == '.eml'])

    print('=' * 80)
    print(f'{label} Detection Test Results')
    print('=' * 80)
    print(f'Testing {len(files)} {label.lower()} examples...\n')

    passed = 0
    failed = 0
    failures = []

    for filepath in files:
        # Parse email and run detection pipeline
        parsed = parse_eml(filepath)
        subject, from_field = parsed.subject, parsed.from_field
        signals, is_spam, rule = analyze_email(*parsed)

        if is_spam:
            # Expected: spam correctly detected
            passed += 1
            print(f'✅ PASS: {filepath.name[:60]}')
            print(f'   Subject: {subject[:60]}')
            print(f'   Rule: {rule}')
            print(f'   Signals: bulk={signals["bulk_email"]}, clickbait={signals["clickbait_count"]}, '
                  f'fear={signals["fear_mongering"]}, marketing={signals["marketing_format"]}')
            print()
        else:
            # Unexpected: spam was NOT detected — this is a test failure
            failed += 1
            failures.append({
                'file': filepath.name,
                'subject': subject,
                'from': from_field,
                'signals': signals
            })
            print(f'❌ FAIL: {filepath.name}')
            print(f'   Subject: {subject}')
            print(f'   From: {from_field}')
            print(f'   Signals: bulk={signals["bulk_email"]}, clickbait={signals["clickbait_count"]}, '
                  f'fear={signals["fear_mongering"]}, marketing={signals["marketing_format"]}')
            print(f'   Matched: {", ".join(signals["matched_patterns"]) or "NONE"}')
            print()

    # Print spam summary
    print('=' * 80)
    print('SPAM DETECTION SUMMARY')
    print('=' * 80)
    print(f'Total: {len(files)}')
    print(f'Detected: {passed} ({passed/len(files)*100:.1f}%)')
    print(f'Missed: {failed} ({failed/len(files)*100:.1f}%)')

    return passed, failed, failures


# =============================================================================
# Test: Ham (Legitimate Email) Verification
# =============================================================================

def run_ham_tests(ham_dir):
    """
    Test that every .eml in ham_dir is correctly allowed through (not flagged).

    These are synthetic emails covering edge cases like bank alerts, Amazon SES
    senders (GitHub, Stripe), security warnings, and articles with words that
    partially match spam patterns. A failure here means a false positive — the
    detection engine is too aggressive and would delete legitimate mail.

    Args:
        ham_dir: Path to directory containing legitimate .eml files.

    Returns:
        Tuple of (ham_passed, ham_total, false_positives) where:
            - ham_passed:       Count of correctly allowed legitimate emails
            - ham_total:        Total number of ham emails tested
            - false_positives:  List of dicts with details for each wrongly flagged email
    """
    # Collect and sort .eml files for deterministic ordering
    ham_files = sorted([f for f in ham_dir.iterdir() if f.suffix == '.eml'])
    ham_total = len(ham_files)
    ham_passed = 0
    false_positives = []

    # Guard: skip if no ham examples exist (avoids division by zero later)
    if not ham_files:
        return 0, 0, []

    print('\n' + '=' * 80)
    print('HAM (Legitimate Email) Testing')
    print('=' * 80)
    print(f'Testing {len(ham_files)} ham examples...\n')

    for filepath in ham_files:
        # Parse email and run detection pipeline
        parsed = parse_eml(filepath)
        subject, from_field = parsed.subject, parsed.from_field
        signals, is_spam, rule = analyze_email(*parsed)

        if not is_spam:
            # Expected: legitimate email correctly allowed through
            ham_passed += 1
            print(f'✅ PASS (not spam): {filepath.name[:60]}')
            print(f'   Subject: {subject[:60]}')
            print(f'   From: {from_field[:60]}')
            print()
        else:
            # Unexpected: legitimate email was wrongly flagged — false positive
            false_positives.append({
                'file': filepath.name,
                'subject': subject,
                'from': from_field,
                'rule': rule,
                'signals': signals
            })
            print(f'❌ FALSE POSITIVE: {filepath.name}')
            print(f'   Subject: {subject}')
            print(f'   From: {from_field}')
            print(f'   Wrongly triggered: {rule}')
            print(f'   Signals: bulk={signals["bulk_email"]}, clickbait={signals["clickbait_count"]}, '
                  f'fear={signals["fear_mongering"]}, marketing={signals["marketing_format"]}')
            print()

    # Print ham summary
    print('=' * 80)
    print('HAM TESTING SUMMARY')
    print('=' * 80)
    print(f'Total: {ham_total}')
    print(f'Correctly allowed: {ham_passed} ({ham_passed/ham_total*100:.1f}%)')
    print(f'False positives: {len(false_positives)} ({len(false_positives)/ham_total*100:.1f}%)')

    return ham_passed, ham_total, false_positives


# =============================================================================
# Phase 6: Performance Benchmark
# =============================================================================

def run_performance_tests(all_emails):
    """
    Benchmark analyze_email() throughput across the full test corpus.

    Informational only — not a pass/fail test. Prints P50/P95/P99 per-email
    timings and a rough Apps Script estimate. Helps verify that the detection
    engine won't approach the 6-minute per-trigger timeout even at the
    50-email-per-run limit.

    Python executes regex 5-10x faster than Apps Script V8. Multiply the
    measured P99 by 10 and by MAX_EMAILS_PER_RUN (50) to get a conservative
    upper-bound GAS estimate.

    Args:
        all_emails: List of (subject, from_field, has_amazon_ses, body, has_attachment)
                    tuples — typically the combined spam + scam + ham corpus.
    """
    if not all_emails:
        print('  (no emails to benchmark)')
        return

    RUNS = 10  # repeat the full corpus N times for stable percentiles
    timings_ms = []

    for _ in range(RUNS):
        for parsed in all_emails:
            t0 = time.perf_counter()
            analyze_email(*parsed)
            timings_ms.append((time.perf_counter() - t0) * 1000)

    timings_ms.sort()
    n = len(timings_ms)
    p50 = timings_ms[n // 2]
    p95 = timings_ms[int(n * 0.95)]
    p99 = timings_ms[int(n * 0.99)]

    print('=' * 80)
    print('Performance Benchmark (informational)')
    print('=' * 80)
    print(f'  Corpus: {len(all_emails)} emails × {RUNS} runs = {n} samples')
    print(f'  Per-email timing (Python):  P50={p50:.3f}ms  P95={p95:.3f}ms  P99={p99:.3f}ms')

    # Conservative GAS estimate: Python is ~10x faster than Apps Script V8.
    # Multiply P99 × 10 (GAS overhead) × 50 (max emails/run) for worst case.
    gas_estimate_s = p99 * 10 * 50 / 1000
    print(f'  Estimated GAS worst case:   P99 × 10x × 50 emails ≈ {gas_estimate_s:.1f}s '
          f'(budget: 360s)')
    if gas_estimate_s > 60:
        print('  ⚠️  WARNING: extrapolated GAS time exceeds 60s — review pattern complexity')
    else:
        print('  ✅ Well within 6-minute Apps Script trigger budget')


# =============================================================================
# Phase 7: JS/Python Signal Parity
#
# The problem this solves: everything above tests the PYTHON mirror of the
# detection logic. Option B keeps the PATTERNS honest by parsing them out of
# the .gs source, but the LOGIC is written twice, so a fix applied to the .gs
# and not to the mirror passes every test in this file. That is not
# hypothetical — it happened once, and was caught only because someone happened
# to add a scam fixture.
#
# The previous answer was hand-copied "parity tables" in this file and in
# tests/test_link_graph.js. Those have the same flaw one level up: a human has
# to remember to update both sides.
#
# So compare the two implementations mechanically. Python owns the INPUTS — it
# already parses the .eml files, so there is no second .eml parser to drift —
# and pipes them to tests/parity_signals.js, which runs them through the real
# collectSignals(), makeVerdict() and getRuleFromSignals(). Then assert the two
# agree, signal by signal, on every fixture.
#
# It extends itself, which is the point: every new .eml is automatically a
# parity case, and every new signal is automatically compared. A signal added
# to the .gs with no Python counterpart fails on the coverage check below
# rather than silently going untested.
# =============================================================================

# JS camelCase -> Python snake_case. Derived mechanically, with an explicit
# table only for names that are not a straight case conversion. Anything
# missing is reported as a failure, never skipped.
_PARITY_KEY_OVERRIDES = {
    'bulkEmailService': 'bulk_email',
}


def _camel_to_snake(name):
    return re.sub(r'(?<!^)(?=[A-Z])', '_', name).lower()


def run_parity_tests():
    """
    Assert the Python mirror and the shipped JavaScript agree on every fixture.

    Returns True if they agree everywhere, False otherwise.
    """
    print('=' * 80)
    print('JS/Python Signal Parity')
    print('=' * 80)

    bridge = Path(__file__).parent / 'parity_signals.js'
    if not bridge.exists():
        print(f'❌ missing {bridge}')
        return False

    # Build the shared input set from the same parse_eml the rest of the suite
    # uses, so both implementations see byte-identical inputs.
    cases, parsed_by_file = [], {}
    for folder in ('spam_examples', 'scam_examples', 'ham_examples', 'spam_folder_examples'):
        d = Path(__file__).parent / folder
        if not d.exists():
            continue
        for f in sorted(d.glob('*.eml')):
            try:
                pe = parse_eml(f)
            except ValueError as e:
                print(f'❌ {f.name}: {e}')
                return False
            raw = f.read_text(encoding='utf-8', errors='ignore')
            key = f'{folder}/{f.name}'
            parsed_by_file[key] = pe
            cases.append({
                'file': key,
                'subject': pe.subject,
                'from': pe.from_field,
                'to': _decoded_to(raw),
                'plainBody': pe.body,
                'html': pe.html,
                'raw': raw,
                'hasAttachment': bool(pe.has_attachment),
            })

    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False,
                                     encoding='utf-8') as tf:
        json.dump(cases, tf)
        tmp = tf.name

    try:
        proc = subprocess.run(['node', str(bridge), tmp],
                              capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        print('❌ node not found — the parity phase needs Node (CI installs it)')
        return False
    except subprocess.TimeoutExpired:
        print('❌ parity bridge timed out')
        return False
    finally:
        os.unlink(tmp)

    if proc.returncode != 0:
        print(f'❌ parity bridge failed (exit {proc.returncode})')
        print(proc.stderr[:2000])
        return False

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        print(f'❌ parity bridge produced invalid JSON: {e}')
        print(proc.stdout[:500])
        return False

    js_keys, js_results = payload['signalKeys'], payload['results']
    failures = []

    # ── The key list must not be empty ─────────────────────────────────────
    #
    # Everything below iterates js_keys. An empty list compares NOTHING and
    # prints "all 0 JS signals have a Python counterpart" followed by
    # "81 fixtures agree on all 0 signals" — a green run that asserted nothing.
    # The bridge now exits non-zero on a null probe, and this is the second
    # half of that guard: it also catches the count silently shrinking.
    #
    # If you added or removed a signal, change this number deliberately and
    # mirror the signal in analyze_email().
    EXPECTED_SIGNAL_COUNT = 23  # 23 since v6.122.0 (accountReviewLure)
    if len(js_keys) != EXPECTED_SIGNAL_COUNT:
        failures.append(
            f'the JS source exposes {len(js_keys)} detection signals, expected '
            f'{EXPECTED_SIGNAL_COUNT} ({", ".join(sorted(js_keys)) or "none"}) — '
            f'if this is a deliberate change, update EXPECTED_SIGNAL_COUNT and '
            f'mirror the signal in analyze_email()')

    # ── Coverage: every JS signal must have a Python counterpart ───────────
    # This is the drift guard for NEW signals. Adding one to the .gs source
    # without mirroring it here fails immediately, instead of the signal simply
    # never being exercised by the corpus.
    sample, _, _ = analyze_email('x', 'a@b.invalid', False)
    key_map = {}
    for jk in js_keys:
        pk = _PARITY_KEY_OVERRIDES.get(jk, _camel_to_snake(jk))
        if pk not in sample:
            failures.append(
                f'signal {jk!r} exists in the .gs source but the Python mirror '
                f'has no {pk!r} — mirror it in analyze_email(), or add an entry '
                f'to _PARITY_KEY_OVERRIDES if it is named differently')
        else:
            key_map[jk] = pk

    if not failures:
        print(f'✅ all {len(js_keys)} JS signals have a Python counterpart')

    # ── Per-fixture comparison ─────────────────────────────────────────────
    compared = 0
    for case in cases:
        key = case['file']
        js = js_results.get(key)
        if js is None:
            failures.append(f'{key}: no JS result returned')
            continue
        if 'error' in js:
            failures.append(f'{key}: JS threw — {js["error"][:200]}')
            continue

        pe = parsed_by_file[key]
        py_signals, py_is_spam, _ = analyze_email(*pe)
        # Numeric parity of the finance-pitch score on the same text JS scored.
        if js.get('whitelisted'):
            pass          # whitelisted senders short-circuit before any scoring, on both sides
        elif 'pitchScoreValue' in js:
            _body = pe.body.strip() or re.sub(r'<[^>]+>', '', pe.html)
            _py_score = _bayes_score(_bayes_tokens(
                pe.subject, _body, bool(_raw_header(case['raw'], 'List-Unsubscribe'))))
            if _py_score != js['pitchScoreValue']:
                failures.append(f'{key}: finance-pitch score JS={js["pitchScoreValue"]} Python={_py_score}')
        else:
            failures.append(f'{key}: the bridge returned no pitchScoreValue')
        py_whitelisted = 'whitelisted' in py_signals.get('matched_patterns', [])

        if js['whitelisted'] != py_whitelisted:
            failures.append(
                f'{key}: whitelisted differs — JS={js["whitelisted"]} '
                f'Python={py_whitelisted}')
            continue
        if js['whitelisted']:
            compared += 1
            continue

        # ── _degraded must be false across the corpus ──────────────────────
        #
        # The bridge has always computed this and nothing ever read it. It is
        # true when a signal threw and was skipped, which means the verdict was
        # reached on less evidence than intended — and no fixture is supposed to
        # do that. Asserting today's truth turns a silent change into a failure:
        # if a future edit makes a signal throw on real mail, this goes red
        # instead of the corpus quietly grading itself on 10 signals.
        #
        # The Python mirror has no _degraded counterpart by design (it has no
        # per-signal try/catch), so this is asserted against the constant rather
        # than compared across implementations.
        if js.get('degraded') is not False:
            failures.append(
                f'{key}: a signal threw and was skipped in the JS source '
                f'(_degraded=true) — the verdict for this fixture was reached '
                f'with incomplete evidence')

        for jk, pk in key_map.items():
            jv, pv = js['signals'][jk], py_signals[pk]
            # Normalize: JS booleans vs Python bools, counts vs ints.
            if isinstance(jv, bool) or isinstance(pv, bool):
                same = bool(jv) == bool(pv)
            else:
                same = int(jv) == int(pv)
            if not same:
                failures.append(f'{key}: {jk}=JS({jv!r}) vs {pk}=Python({pv!r})')

        if bool(js['isSpam']) != bool(py_is_spam):
            failures.append(
                f'{key}: VERDICT differs — JS={js["isSpam"]} Python={py_is_spam}')
        compared += 1

    if failures:
        print(f'\n❌ {len(failures)} parity failure(s) across {compared} fixture(s):')
        for f in failures[:40]:
            print(f'   {f}')
        if len(failures) > 40:
            print(f'   ... and {len(failures) - 40} more')
        print('\n   A mismatch means the .gs source and the Python mirror in this')
        print('   file have diverged. The .gs is what ships — fix the mirror to')
        print('   match it, unless the .gs is the side that is wrong.')
        return False

    print(f'✅ {compared} fixtures agree on all {len(key_map)} signals and the verdict')
    return True


# =============================================================================
# Phase 5: Edge Case Tests
# =============================================================================

def run_edge_case_tests():
    """
    Verify robustness against malformed, pathological, and boundary inputs.

    These tests call analyze_email() directly with crafted inputs — no .eml
    files needed. They target crashes and mis-classifications rather than
    detection accuracy. A failure here means the engine is fragile in ways
    that could cause silent misses or unhandled exceptions in production.

    Returns:
        True if all edge cases pass, False if any fail.
    """
    passed = 0
    failed = 0

    def check(name, condition, explanation=''):
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f'  ✅ {name}')
        else:
            failed += 1
            print(f'  ❌ FAIL: {name}' + (f' — {explanation}' if explanation else ''))

    print('=' * 80)
    print('Edge Case Tests')
    print('=' * 80)

    # ── Bare address From (no display name, no angle brackets) ───────────────
    # extractEmailAddress() must fall back to full string and not crash
    _, is_spam, _ = analyze_email('', 'noreply@example.com', False)
    check('bare address From: no crash', not is_spam,
          'empty subject + no signals should not be spam')

    # ── Display name only (no @ address) ────────────────────────────────────
    # Malformed From with no email address at all — should not crash or whitelist
    _, is_spam, _ = analyze_email('Amazing shocking offer', 'A Random Person', True)
    check('display-name-only From: no crash', True)  # just no exception

    # ── Display-name spoofing: whitelisted domain in name, spammer address ───
    # "LinkedIn News <spammer@spam.com>" must NOT bypass whitelist
    signals, is_spam, rule = analyze_email(
        'Shocking investment secret revealed',
        'LinkedIn News <info@smartinvestmenttools.com>',
        has_amazon_ses=True
    )
    check('display-name spoof: not whitelisted',
          signals['blacklisted_sender'],
          'smartinvestmenttools.com in address should be blacklisted')

    # ── v6.124.0: Apple's relay host is a transport, not a sender ─────────────
    for addr, spam, want, label in [
        ('mail_at_mail_modesens_com_aaaa1111_bbbb2222@privaterelay.appleid.com', False, False, 'blacklisted origin, inbox'),
        ('news_at_mail_othershop_example_aaaa1111_bbbb2222@privaterelay.appleid.com', False, True, 'other origin, inbox'),
        ('news_at_mail_othershop_example_aaaa1111_bbbb2222@privaterelay.appleid.com', True, False, 'other origin, Gmail Spam'),
        ('a@linkedin.com', True, True, 'ordinary whitelisted sender, Gmail Spam'),
    ]:
        sig, _, _ = analyze_email('Hello', f'X <{addr}>', False, in_gmail_spam=spam)
        check(f'relay whitelist ({label})', ('whitelisted' in sig['matched_patterns']) == want)

    # ── v6.104.0: a whitelisted ADDRESS written into the display name ────────
    # extractEmailAddress() took the FIRST <...>, so this skipped every signal.
    wl_cases = [
        ('"FinRiseX <news@betakit.com>" <team@your.finrisex.com>', False, 'quoted name holding a whitelisted address'),
        ('FinRiseX <news@betakit.com> <team@your.finrisex.com>', False, 'unquoted name holding a whitelisted address'),
        ('team@your.finrisex.com (FinRiseX <news@betakit.com>)', False, 'comment form holding a whitelisted address'),
        ('BetaKit <alex.riehl@betakit.com>', True, 'ordinary whitelisted sender'),
        ('"Riehl, Alex" <alex.riehl@betakit.com>', True, 'quoted whitelisted sender'),
        ('alex.riehl@betakit.com', True, 'bare whitelisted address'),
        ('"news@betakit.com" <alex.riehl@betakit.com>', True, 'whitelisted address in the name of a whitelisted sender'),
        ('"Madison (missioncreekah@gmail.com)" <no-reply@app.ezyvet.com>', True, 'staff-via-platform: a Gmail address in the name (ezyvet)'),
        ('X <"team"@mill.example> <news@betakit.com>', False, 'two angle-addrs, quoted local part'),
        ('X <team(c)@mill.example> <news@betakit.com>', False, 'two angle-addrs, comment in local part'),
        ('X <team @mill.example> <news@betakit.com>', False, 'two angle-addrs, space before @'),
        ('Name <news@betakit.com> (team@mill.example)', False, 'comment after the angle-addr'),
        ('x\ufeff@mill.example <news@betakit.com>', True, 'bare text before a single trailing whitelisted angle-addr'),
        ('(news@betakit.com) team@mill.example', False, 'comment before a bare address'),
        ('alex.riehl@betakit.com (BetaKit)', True, 'bare address with a trailing comment'),
        ('<news@betakit.com\ufeff>', False, 'U+FEFF inside the brackets is not whitespace'),
        ('<news@betakit.com\x1c>', False, '\\x1c inside the brackets is not whitespace'),
    ]
    for from_field, want, label in wl_cases:
        sig, _, _ = analyze_email('Hello', from_field, True)
        got = 'whitelisted' in sig.get('matched_patterns', [])
        check(f'whitelist ({label}): {"whitelisted" if want else "judged"}', got == want, from_field)
    sig, _, _ = analyze_email('Hello', '"FinRiseX <news@betakit.com>" <team@your.finrisex.com>', True)
    check('quoted-name bypass: the REAL address is judged (blacklisted finrisex.com)', sig['blacklisted_sender'])

    # ── Null bytes and control characters in subject ─────────────────────────
    # sanitizeInput() must truncate cleanly; no crash or unexpected pattern fire
    null_subject = 'Hello\x00World\x01\x02\x03'
    _, is_spam, _ = analyze_email(null_subject, 'sender@example.com', False)
    check('null bytes in subject: no crash', True)

    # ── Maximum-length display name triggers suspiciousFromName ─────────────
    # MAX_DISPLAY_NAME_LENGTH is 50; a 51-char name must trip the signal
    long_name = 'A' * (MAX_DISPLAY_NAME_LENGTH + 1)
    signals, _, _ = analyze_email('Hello', f'{long_name} <sender@example.com>', False)
    check('51-char display name → suspiciousFromName',
          signals['suspicious_from_name'],
          f'name length {MAX_DISPLAY_NAME_LENGTH + 1} > limit {MAX_DISPLAY_NAME_LENGTH}')

    # ── Exactly at display name limit: no false positive ────────────────────
    exact_name = 'B' * MAX_DISPLAY_NAME_LENGTH
    signals, _, _ = analyze_email('Hello', f'{exact_name} <sender@example.com>', False)
    check(f'{MAX_DISPLAY_NAME_LENGTH}-char display name: no suspiciousFromName flag',
          not signals['suspicious_from_name'],
          f'name length exactly {MAX_DISPLAY_NAME_LENGTH} should not trigger')

    # ── Empty subject + attachment triggers Rule 5 ───────────────────────────
    signals, is_spam, rule = analyze_email('', 'sender@example.com', False,
                                            body='', has_attachment=True)
    check('empty subject + attachment → Rule 5 spam',
          is_spam and 'RULE 5' in rule)

    # ── Empty subject + NO attachment: not spam ──────────────────────────────
    _, is_spam, _ = analyze_email('', 'sender@example.com', False,
                                   body='', has_attachment=False)
    check('empty subject without attachment: not spam', not is_spam)

    # ── All-empty inputs: no crash, not spam ─────────────────────────────────
    _, is_spam, _ = analyze_email('', '', False, body='', has_attachment=False)
    check('all-empty inputs: no crash, not spam', not is_spam)

    # ── 100KB subject: truncated, no crash, no false positive ───────────────
    # sanitizeInput() caps at LIMITS.maxInputChars; verify no exception and
    # that a string of neutral chars doesn't trigger any pattern
    big_subject = 'a' * 100_001
    _, is_spam, _ = analyze_email(big_subject, 'sender@example.com', False)
    check('100KB subject: no crash, not spam', not is_spam)

    # ── Rule 6: Service impersonation — Google Docs subject from attacker ────
    signals, is_spam, rule = analyze_email(
        'Document shared with you',
        'registrar@ywammaui.org',
        has_amazon_ses=False
    )
    check('Google Docs subject from non-Google sender → Rule 6 phishing',
          is_spam and 'RULE 6' in rule,
          'service impersonation should fire without bulk email requirement')

    # ── Rule 6: Service impersonation — invite subject from attacker ─────────
    signals, is_spam, rule = analyze_email(
        'Registrar YWAM Maui invited you to edit the following document',
        'registrar@ywammaui.org',
        has_amazon_ses=False
    )
    check('Google Docs invite subject from non-Google sender → Rule 6 phishing',
          is_spam and 'RULE 6' in rule)

    # ── Rule 6 ham: real Google Docs notification should NOT trigger ──────────
    _, is_spam, _ = analyze_email(
        'Document shared with you',
        'drive-shares-noreply@google.com',
        has_amazon_ses=False
    )
    check('Google Docs subject from google.com → not spam',
          not is_spam,
          'real Google notifications must not be false-positived')

    # ── URL host extraction: the bypass table ──────────────────────────────
    # Security-critical parsing. Each row is a real technique for making a
    # host look like one thing to a filter and another to a mail client. Keep
    # in sync with the identical table in the Node test for the .gs source.
    for href, expected in [
        ('https://cptlbpolicy.com/',       'cptlbpolicy.com'),
        # userinfo: browsers resolve this to evil.com, so we must too
        ('https://docusign.net@evil.com/', 'evil.com'),
        ('https://a@b@evil.com/',          'evil.com'),
        # suffix bug: must NOT be treated as docusign.net
        ('https://docusign.net.evil.com/', 'docusign.net.evil.com'),
        ('https://EU.DocuSign.NET:443/x',  'eu.docusign.net'),
        ('https://docusign.net./',         'docusign.net'),
        ('//docusign.net/x',               'docusign.net'),
        ('https:evil.com',                 'evil.com'),
        ('https:\\\\evil.com',             'evil.com'),
        ('https://ev\til.com',             'evil.com'),
        ('mailto:x@docusign.net',          ''),
        ('javascript:alert(1)',            ''),
        ('#anchor',                        ''),
        ('/relative/path',                 ''),
        ('',                               ''),
        ('https://[2001:db8::1]:8443/x',   '[2001:db8::1]'),
    ]:
        got = _extract_url_host(href)
        check(f'extractUrlHost({href!r}) → {expected!r}', got == expected,
              f'got {got!r}')

    for host, dom, want in [
        ('docusign.net',          'docusign.net', True),
        ('eu.docusign.net',       'docusign.net', True),
        ('notdocusign.net',       'docusign.net', False),   # prefix bug
        ('docusign.net.evil.com', 'docusign.net', False),   # suffix bug
        ('evil.com',              'docusign.net', False),
    ]:
        check(f'hostMatchesDomain({host!r}, {dom!r}) is {want}',
              _host_matches_domain(host, dom) == want)

    # ── Whitelist bypass regression ────────────────────────────────────────
    # Substring matching here was a total detection bypass.
    for addr, want in [
        ('mail@linkedin.com.secure-login.top', False),
        ('a@notlinkedin.com',                  False),
        ('news@linkedin.com',                  True),
        ('news@e.linkedin.com',                True),
    ]:
        check(f'addressMatchesDomain({addr!r}, linkedin.com) is {want}',
              _address_matches_domain(addr, 'linkedin.com') == want,
              'substring matching here bypasses ALL detection')

    signals, is_spam, _ = analyze_email(
        'URGENT: account TERMINATED - act NOW!!!',
        'Breaking News <mail@linkedin.com.secure-login.top>', True,
        'wallet drainer airdrop claim your bitcoin now')
    check('lookalike whitelist domain no longer bypasses detection',
          'whitelisted' not in signals['matched_patterns'] and is_spam,
          'a domain merely CONTAINING a whitelisted string must not be trusted')

    # ── Brand-mismatched CTA ───────────────────────────────────────────────
    signals, _, rule = analyze_email(
        'Capital B | Bitcoin Policy Brief', 'Capital B <info@cptlbnews.press>', True,
        html='<a href="https://cptlbpolicy.com/">VIEW IN DOCUSIGN&#x2192;</a>')
    check('brand-mismatched CTA → Rule 7 phishing',
          signals['brand_mismatched_cta'] and rule.startswith('RULE 7'))

    signals, _, _ = analyze_email(
        'Complete with DocuSign', 'DocuSign <dse@docusign.net>', False,
        html='<a href="https://eu.docusign.net/Signing?a=1"><span>VIEW IN '
             '<span>DOCUSIGN</span></span></a>')
    check('genuine docusign.net CTA does not fire',
          not signals['brand_mismatched_cta'],
          'real DocuSign mail must never be flagged')

    signals, _, _ = analyze_email(
        'Invoice ready', 'Vendor <billing@vendor.ca>', True,
        html='<a href="https://u88.ct.sendgrid.net/ls/click?upn=x">View in DocuSign</a>')
    check('ESP-wrapped brand CTA abstains',
          not signals['brand_mismatched_cta'],
          'a click-tracker hides the destination — unverifiable, not malicious')

    signals, _, _ = analyze_email(
        'Sign please', 'Acme <a@acme.com>', False,
        html='<a href="https://click.acme.com/x">Review in DocuSign</a>')
    check('CNAMEd tracker label abstains', not signals['brand_mismatched_cta'])

    signals, _, _ = analyze_email(
        'About us', 'X <a@b.com>', False,
        html='<a href="https://evil.com/">About DocuSign</a>')
    check('brand in prose without a CTA verb does not fire',
          not signals['brand_mismatched_cta'],
          'a genuine DocuSign footer says "About DocuSign"')

    signals, _, _ = analyze_email(
        'x', 'X <a@b.com>', False,
        html='<a href="https://evil.com/">Open D&#111;cu&shy;Sign</a>')
    check('entity-obfuscated brand name still detected',
          signals['brand_mismatched_cta'],
          'entity decoding is load-bearing, not cosmetic')

    signals, _, _ = analyze_email(
        'x', 'X <a@b.com>', False,
        html='<a href="https://evil.com/">View <span>Docu</span><span>Sign</span></a>')
    check('brand split across nested elements still detected',
          signals['brand_mismatched_cta'])

    signals, _, _ = analyze_email(
        'x', 'Acme <a@acme.com>', False,
        html='<a href="https://sign.acme.com/x">View in DocuSign</a>')
    check('sender-aligned host abstains', not signals['brand_mismatched_cta'],
          'a company linking its own infrastructure impersonates no one')

    signals, _, _ = analyze_email(
        'x', 'X <a@b.com>', False,
        html='<a href="https://docusign.net@evil.com/">Review in DocuSign</a>')
    check('userinfo-disguised host still detected',
          signals['brand_mismatched_cta'])

    # ── Anchor scan bounds (ReDoS) ─────────────────────────────────────────
    # An unclosed <a> is tolerated by mail clients, so a paired-tag regex
    # scanning to end-of-document per anchor is attacker-reachable and
    # polynomial. These assert the bound holds.
    pathological = '<a href="https://evil.com/">DOCUSIGN' * 900
    t0 = time.perf_counter()
    signals, _, _ = analyze_email('hi', 'x@y.com', False, html=pathological)
    elapsed = time.perf_counter() - t0
    check('900 unclosed anchors complete in < 250ms', elapsed < 0.25,
          f'took {elapsed * 1000:.0f}ms — anchor scan may be unbounded')
    check('anchor count is bounded by LIMITS',
          len(_extract_anchors(pathological)) <= MAX_ANCHORS_SCANNED)

    huge = 'x' * 500000 + '<a href="https://evil.com/">View in DocuSign</a>'
    t0 = time.perf_counter()
    analyze_email('hi', 'x@y.com', False, html=huge)
    elapsed = time.perf_counter() - t0
    check('500KB body completes in < 250ms', elapsed < 0.25,
          f'took {elapsed * 1000:.0f}ms')

    # ── Parity cases with tests/test_link_graph.js ─────────────────────────
    # These mirror rows in the JS suite. The Python helpers are a hand-written
    # mirror of the .gs implementations, so a fix applied to one side and not
    # the other is the expected failure mode — it happened once already, and a
    # new scam fixture caught it. Keep both tables in step.
    for addr, dom, want in [
        ('dragonfly@attacker.tld',           'dragonfly',            False),
        ('a@dragonfly-evil.ru',              'dragonfly',            True),
        ('financebuzz@realcompany.com',      'financebuzz',          False),
        ('x@news.financebuzz.com',           'financebuzz',          True),
        ('customerservice@stanley-evil.com', 'customerservice@stan', False),
        ('customerservice@stan.com',         'customerservice@stan', True),
    ]:
        check(f'addressMatchesDomain({addr!r}, {dom!r}) is {want}',
              _address_matches_domain(addr, dom) == want,
              'the local part is attacker-chosen — substring entries must test the host')

    # Mirror of the appleRelayOriginHost table in tests/test_link_graph.js (v6.120.0).
    for addr, want in [
        ('info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@icloud.com', 'truesanity.com'),
        ('bounce-kl_27525905172-kl_101101m8kn7s86yr7ky2-h-0c5d083e07=2_at_send_truesanity_com_wrf25aa9mmkwad_0am62987@icloud.com', 'send.truesanity.com'),
        ('toktok_at_info_glovoapp_com_h7tf2tnbqw_23efc3dd@privaterelay.appleid.com', 'info.glovoapp.com'),
        ('first_last_at_shop_co_uk_abc123_def456@icloud.com', 'shop.co.uk'),
        ('info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@icloud.com.evil.net', ''),
        ('info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@gmail.com', ''),
        ('geoff@icloud.com', ''),
        ('info_at_truesanity_com@icloud.com', ''),
        ('info_at_com_aaa_bbb@icloud.com', ''),
        ('_at_truesanity_com_aaa_bbb@icloud.com', ''),
        ('x_at_truesanity_com_aaa_b-b@icloud.com', ''),
        ('x_at_host_123_aaa_bbb@icloud.com', ''),
    ]:
        check(f'appleRelayOriginHost({addr!r}) is {want!r}',
              _apple_relay_origin_host(addr) == want,
              'decode only the observed Apple relay shape, else nothing')

    for label in ('r', 'go', 'click', 't', 'e', 'em', 'link', 'url'):
        signals, _, _ = analyze_email(
            'x', 'Capital B <info@cptlbnews.press>', True,
            html=f'<a href="https://{label}.cptlbpolicy.com/">VIEW IN DOCUSIGN</a>')
        check(f'tracker label on attacker domain fires: {label}.cptlbpolicy.com',
              signals['brand_mismatched_cta'],
              'one CNAME must not defeat Signal 7')

    signals, _, _ = analyze_email(
        'x', 'Acme <billing@acme.com>', True,
        html='<a href="https://click.acme.com/x">View in DocuSign</a>')
    check('sender-owned CNAMEd tracker still abstains',
          not signals['brand_mismatched_cta'])

    signals, _, _ = analyze_email(
        'x', 'Ironclad <n@ironclad.com>', False,
        html='<a href="https://app.ironcladapp.com/x">Sign Now</a>')
    check('"Sign Now" does not fire (signnow key removed)',
          not signals['brand_mismatched_cta'],
          'normalisation collapses "Sign Now" to "signnow"')

    signals, _, _ = analyze_email(
        'x', 'X <a@b.com>', False,
        html='<a href="https://evil.com/">Please review and open your secure '
             'DocuSign document envelope today</a>')
    check('67-char natural CTA label fires', signals['brand_mismatched_cta'],
          'the length bound must be measured on normalised text')

    signals, _, _ = analyze_email(
        'x', 'News <e@news.com>', False,
        html='<a href="https://news.example.com/">This newsletter discusses how '
             'DocuSign and other electronic signature vendors approach compliance '
             'review across regulated industries today</a>')
    check('long prose mentioning the brand still abstains',
          not signals['brand_mismatched_cta'])

    # HTML shapes that used to bypass the anchor scanner. Kept in step with
    # tests/test_link_graph.js, which asserts the same rows against the JS.
    for desc, html in [
        ('title=">" swallowing the tag end',
         '<a title=">" href="https://evil.com/">VIEW IN DOCUSIGN</a>'),
        ('slash attribute separator',
         '<a/href="https://evil.com/">VIEW IN DOCUSIGN</a>'),
        ('image-only CTA via alt',
         '<a href="https://evil.com/"><img alt="View in DocuSign" src="x.png"></a>'),
        ('image CTA via aria-label',
         '<a href="https://evil.com/" aria-label="Open in DocuSign"><img src="x.png"></a>'),
    ]:
        signals, _, _ = analyze_email('x', 'X <a@b.com>', False, html=html)
        check(f'bypass shape now fires: {desc}', signals['brand_mismatched_cta'],
              'renders normally in a mail client, so it must not be invisible')

    signals, _, _ = analyze_email(
        'x', 'DocuSign <dse@docusign.net>', False,
        html='<a href="https://na3.docusign.net/Signing?a=1"><img alt="Review Document"></a>')
    check('genuine DocuSign image button still abstains',
          not signals['brand_mismatched_cta'])

    signals, _, _ = analyze_email(
        'x', 'X <a@b.com>', False,
        html='<abbr href="https://evil.com/">VIEW IN DOCUSIGN</abbr>')
    check('<abbr> is not treated as an anchor', not signals['brand_mismatched_cta'])

    check('entity decoding does not double-decode',
          _decode_html_entities('&amp;#47;') == '&#47;',
          'double-decoding hands the attacker a free layer of indirection')
    check('out-of-range codepoint does not raise',
          _decode_html_entities('a&#1114112;b') == 'ab')

    # ── spam_folder_examples/: Gmail already flagged these ─────────────────
    # They must CORROBORATE (the Heart Doctor fixture also convicts in the inbox as Rule 13 - it
    # prints a mill address - and since v6.100.0 Rules 13 and 14 corroborate like every other
    # inbox conviction); so the Spam-folder review deletes them now instead of after the grace period.
    # Mirrors hasCorroboratingSignal() in Cleanup.gs (test_disposition.js pins
    # the JS function itself).
    def _corroborates(sig):
        strong = (sig['blacklisted_sender'] or sig['service_impersonation'] or
                  sig['brand_mismatched_cta'] or sig['free_mail_random_local'] or
                  sig['callback_phishing'] or sig['self_named_sender'] or
                  sig['calendar_lure'] or sig['empty_subject_with_attachment'] or
                  sig['attachment_payload_scam'] or sig['sponsored_ad_template'] or
                  sig['blacklisted_relay_identity'] or sig['mill_footer_address'] or
                  sig['pitch_score'] or sig['fake_tld_sender'] or sig['gambling_promo'] or
                  sig['account_review_lure'])
        weak = (sig['clickbait_count'] + sig['fear_mongering'] +
                sig['marketing_format'] +
                (sig['suspicious_from_name'] or sig['headline_from_name']))
        return strong or weak >= 2
    # Signal 16 (v6.98.0): the real Macro View fixture fires; a same-building tenant (ham) does not;
    # and the strip corpus is the SAME table test_disposition.js pins against the shipped JS.
    _mv, _, _ = analyze_email(*parse_eml(Path(__file__).parent / 'spam_examples' /
                                         'Over 100 banks rigged - Macro View Digest.eml'))
    check('Signal 16 fires on the real Macro View Digest fixture', _mv['mill_footer_address'])
    # v6.123.0: the harness must read HTML-only mail as Gmail shows it. With <style> words counted
    # the Trade Signal Watch miss looked caught by Rule 14 (595) while production scored it 525.
    check('HTML-only body: style, script, head and comments are not text; entities are decoded',
          _html_to_plain('<head><title>T</title><style>.button{}</style></head><!-- hid <b>x</b> -->'
                         '<STYLE type="a">hidden</STYLE ><script>var a</script><p>A &amp; B</p>') == 'A & B')
    _ts = parse_eml(str(Path(__file__).parent / 'spam_examples' / 'The dollar reset happened in secret - Trade Signal Watch.eml'))
    check('Trade Signal Watch: no stylesheet text in the parsed body',
          '@media' not in _ts.body and 'border-box' not in _ts.body)
    _tsig, _, _trule = analyze_email(_ts.subject, _ts.from_field, _ts.has_bulk_service, body=_ts.body,
                                     html=_ts.html, raw=_ts.raw)
    check('Trade Signal Watch: brand and operator each convict; the pitch score alone does not',
          _tsig['blacklisted_relay_identity'] and _tsig['mill_footer_address'] and not _tsig['pitch_score'], str(_trule))
    _tn, _, _ = analyze_email(*parse_eml(Path(__file__).parent / 'ham_examples' /
                                         "Tenant newsletter in the mill's building with List-Unsubscribe.eml"))
    check('a same-building tenant newsletter (another suite, with List-Unsubscribe) does not fire',
          not _tn['mill_footer_address'])
    # Signal 16 (c) (v6.102.0): the Monevex fixture also carries the operator-name needle, so
    # Phase 7 parity on mill_footer_address cannot see the (c) mirror. Pin it directly.
    _mx = parse_eml(Path(__file__).parent / 'spam_examples' / 'Tesla stopped making the Model S - Monevex.eml')
    check('Signal 16 (c) fires on the Monevex fixture by itself (Sponsored Content + two publishers)',
          _mill_promo_credit(_strip_quoted_and_forwarded(_mx.body)) == 'paradigm press + oxford club',
          repr(_mill_promo_credit(_strip_quoted_and_forwarded(_mx.body))))
    for _txt, _want, _why in [
        ('Sponsored Content\nParadigm Press\nThe Oxford Club', True, 'heading then two publishers'),
        ('This digest may contain sponsored content.\nStansberry Research and Brownstone Research', False, 'a sentence is not a heading'),
        ('Weiss Ratings and InvestorPlace\nSponsored Content\nx', False, 'publishers before the heading'),
        ('Sponsored Content\nWeiss Ratings\nWeiss Ratings', False, 'one publisher twice'),
        ('Sponsored Content\nDr. Ann Stansberry, behind the markets', False, 'a surname is not stansberry research'),
    ]:
        check(f'Signal 16 (c) mirror: {_why}', bool(_mill_promo_credit(_txt)) == _want)
    STRIP_CORPUS = [
        ('a\n> b\nc', 'a\nc'),
        ('a\n---------- Forwarded message ---------\nb', 'a'),
        ('a\nOn Tue, 3 Nov 2026 at 9:00 Bob <b@x.example> wrote:\nb', 'a'),
        ('a\nOn Tue\u2028x wrote:\nb', 'a'),
        ('---- original me\u017fsage ----\nb', '---- original me\u017fsage ----\nb'),
        ('\ufeff> q\nk', 'k'),
        ('a\nFrom: x\nSent: y\nb', 'a'),
        ('a\nFrom: x\nb', 'a\nFrom: x\nb'),
        ('', ''),
    ]
    for _in, _want in STRIP_CORPUS:
        check(f'strip corpus agrees with the JS table: {_in[:28]!r}',
              _strip_quoted_and_forwarded(_in) == _want, repr(_strip_quoted_and_forwarded(_in)))
    # Signal 18 (v6.110.0): the Python mirror on the same cases test_disposition.js pins in JS.
    # Phase 7 parity only sees fixtures, and no fixture has an aligned DKIM pass or a mixed host list.
    import datetime as _dt
    _now18 = SIGNAL18_FROZEN_NOW_MS
    _ar18 = 'Authentication-Results: mx.google.com;\r\n dkim=pass header.i=@sb075.parlakbulut.my.id;\r\n'
    def _r18(lu, ar=_ar18):
        return ar + (f'List-Unsubscribe: {lu}\r\n' if lu else '') + 'Subject: x\r\n\r\nbody\r\n'
    for _addr, _lu, _ar, _want, _why in [
        ('a@x.ymv', '<http://u.qkx/LEAVE>', _ar18, True, 'fake From + fake unsubscribe + unrelated DKIM'),
        ('nas@diskstation.lab', '', _ar18, False, 'no List-Unsubscribe'),
        ('it@corp.intern', '<https://lists.example.com/u>', _ar18, False, 'unsubscribe on a real host'),
        ('a@x.ymv', '<mailto:u@q.qkx>, <https://real.com/u>', _ar18, False, 'one real host'),
        ('a@x.ymv', '<mailto:leave@q.qkx?subject=x>', _ar18, True, 'mailto on a fake host'),
        ('a@x.ymv', '<http://q.qkx/very-long', _ar18, False, 'truncated entry'),
        ('news@email.brandnew', '<http://u.brandnew/x>',
         'Authentication-Results: m; dkim=pass header.i=@email.brandnew\r\n', False, 'aligned DKIM pass'),
        ('news@em.mail.brandnew', '<http://u.brandnew/x>',
         'Authentication-Results: a; dkim=fail header.d=x.com\r\nAuthentication-Results: b; dkim=pass header.d=mail.brandnew\r\n',
         False, 'aligned pass on the parent organisation, second header'),
        ('hello@news.mail.brandnew', '<http://u.brandnew/x>',
         'Authentication-Results: m; dkim=pass header.i=@em.mail.brandnew\r\n', False, 'sibling subdomain aligns'),
        ('news@mail.brandnew', '<http://u.brandnew/x>',
         'Authentication-Results: m; dkim=pass header.i=first_last+tag@mail.brandnew\r\n', False, '+ and _ local part'),
        ('news@mail.brandnew', '<http://u.brandnew/x>',
         'Authentication-Results: m; dkim=pass header.i="@mail.brandnew"\r\n', False, 'quoted header.i'),
        ('GitLab <gitlab@gitlab.corp.intern>', '<https://gitlab.corp.intern/-/sent_notifications/abc/unsubscribe>',
         _ar18, False, 'self-hosted GitLab unsubscribes at its own organisation'),
        ('Alice Example <alice@corp.intern>',
         '<https://lists.corp.intern/mailman/options/all>, <mailto:all-request@lists.corp.intern?subject=unsubscribe>',
         _ar18, False, 'internal Mailman'),
        ('a@x.ymv', '<http://u.qkx/>\r\nList-Unsubscribe: <https://real.com/u>', _ar18, False, 'real host in a second header'),
        ('a@x.ymv', '<http://u.qkx/' + '\U0001F600' * 90 + '>, <https://real.com/u>', _ar18, False, 'real host past 200 chars'),
        ('a@x.ymv', '<http://u.qkx/>, <\x85https://real.com/u>', _ar18, True, 'U+0085 is not trimmed (JS trimSpTab agrees)'),
        ('no-reply@app.vendor.com (Madison <madison@clinic.ymv>)', '<http://u.qkx/>', _ar18, False, 'address in a comment'),
        ('"A" <a@corp.com>, "B" <b@x.ymv>', '<http://u.qkx/>', _ar18, False, 'several mailboxes'),
        ('a@x.ymv (Cloud Storage)', '<http://u.qkx/>', _ar18, False, 'comment form'),
        ('Cloud-Storage <alert-143-23903@nsnvy.ymv>', '<http://tW51Isf.ymv/LEAVE=To>', _ar18, True, 'the real From and unsubscribe'),
        ('a@x.ymv', '<http://u.ymv/>', 'Authentication-Results: m; dkim=pass header.d=evilx.ymv\r\n', True, 'suffix text is not alignment'),
        ('a@x.com', '<http://u.qkx/>', _ar18, False, 'real From TLD'),
        ('a@x.local', '<http://u.local/>', _ar18, False, 'private TLD'),
        ('root@localhost', '<http://u.qkx/>', _ar18, False, 'dotless'),
        ('a@1.2.3.4', '<http://u.qkx/>', _ar18, False, 'numeric label'),
        ('a@x.ymv.', '<HTTP://U.QKX/LEAVE>', _ar18, True, 'trailing dot, upper-case host'),
    ]:
        check(f'Signal 18 mirror: {_why}', _fake_tld_sender(_addr, _r18(_lu, _ar), _now18) == _want)
    _snap18 = _dt.datetime.fromisoformat(TLD_SNAPSHOT_DATE + 'T00:00:00+00:00').timestamp() * 1000
    check('Signal 18 mirror: abstains once the snapshot is over a year old',
          not _fake_tld_sender('a@x.ymv', _r18('<http://u.qkx/>'), _snap18 + TLD_SNAPSHOT_MAX_AGE_DAYS * 86400000 + 1))
    _ham18 = [f.name for f in sorted((Path(__file__).parent / 'ham_examples').glob('*.eml'))
              if analyze_email(*parse_eml(f))[0]['fake_tld_sender']]
    check('Signal 18 fires on no ham fixture', not _ham18, repr(_ham18))
    # Signal 19 (v6.121.0): offer AND terms, both required; the same table test_disposition.js pins in JS.
    for _txt, _want, _why in GAMBLING_PROMO_CASES:
        check(f'Signal 19 mirror: {_why}', _is_gambling_promo(_txt) == _want)
    _ham19 = [f.name for f in sorted((Path(__file__).parent / 'ham_examples').glob('*.eml'))
              if analyze_email(*parse_eml(f))[0]['gambling_promo']]
    check('Signal 19 fires on no ham fixture', not _ham19, repr(_ham19))
    # Signal 20 (v6.122.0): the same table test_disposition.js pins in JS.
    for _name, _host, _txt, _want, _why in ACCOUNT_REVIEW_CASES:
        check(f'Signal 20 mirror: {_why}', _is_account_review_lure(_name, _host, _txt) == _want)
    _ham20 = [f.name for f in sorted((Path(__file__).parent / 'ham_examples').glob('*.eml'))
              if analyze_email(*parse_eml(f))[0]['account_review_lure']]
    check('Signal 20 fires on no ham fixture', not _ham20, repr(_ham20))
    sf_dir = Path(__file__).parent / 'spam_folder_examples'
    for f in sorted(sf_dir.glob('*.eml')):
        sig, _, _ = analyze_email(*parse_eml(f))
        check(f'Spam-folder fixture corroborates: {f.name[:50]}', _corroborates(sig),
              f'weak points {sig["clickbait_count"]} clickbait + fear={sig["fear_mongering"]}; '
              'it would sit out the 7-day grace period')

    # ── Signal 2f: random-case Content-Transfer-Encoding (v6.73.0) ─────────
    def _cte_raw(token):
        return ('From: A <a@example.com>\nTo: x@example.org\nDate: Tue, 06 Oct 2026 03:16:44 +0000\n'
                'Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\n'
                'Content-Transfer-Encoding: ' + token + '\n\nhi\n--b--\n')
    # Security review: another message's headers (forwarded .eml, bounce) sit
    # after a part's blank line, and mail from yourself is skipped.
    _fwd = ('From: A <a@example.com>\nTo: x@example.org\nDate: Tue, 06 Oct 2026 03:16:44 +0000\n'
            'Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\n\n'
            'From: z@q.ivz\nContent-Transfer-Encoding: AYKgrrCx0z\n\nhi\n--b--\n')
    sig, _, _ = analyze_email('Fwd: hello', 'A <a@example.com>', False, raw=_fwd)
    check('2f ignores an encoding token inside a forwarded message',
          'forged_sender_headers' not in sig['matched_patterns'])
    _self = _cte_raw('AYKgrrCx0z').replace('To: x@example.org', 'To: a@example.com')
    sig, _, _ = analyze_email('hello', 'A <a@example.com>', False, raw=_self)
    check('2f skips mail from the recipient\'s own mailbox',
          'forged_sender_headers' not in sig['matched_patterns'])
    for token, expect in [('AYKgrrCx0z', True), ('base64', False), ('BASE64', False),
                          ('Quoted-Printable', False), ('7bit', False), ('8Bit', False),
                          ('7-bit', False), ('utf-8', False), ('x-uuencode', False),
                          ('binary', False)]:
        sig, _, _ = analyze_email('hello', 'A <a@example.com>', False, raw=_cte_raw(token))
        check(f'2f encoding token {token!r} -> {expect}',
              ('forged_sender_headers' in sig['matched_patterns']) == expect,
              'broken-but-innocent tokens must not score; random case must')

    # ── Signal 2g: recipient's local part as the From display name ─────────
    def _name_raw(frm, to='me@aol.com', delivered='geoffcfreedman@gmail.com'):
        return (f'Delivered-To: {delivered}\nFrom: {frm}\nTo: {to}\n'
                'Date: Tue, 06 Oct 2026 03:16:44 +0000\n\nhi\n')
    for frm, delivered, expect, why in [
        ('geoff.c.freedman <alert-4419@plisc.ivz>', 'geoffcfreedman@gmail.com', True,
         'the 2026-10-06 phish: To forged, recipient from Delivered-To'),
        ('"geoff.c.freedman" <a@x.ivz>', 'geoff.c.freedman@gmail.com', True,
         'quoted, dotted Delivered-To'),
        ('geoff.c.freedman <geoff.c.freedman+notes@gmail.com>', 'geoffcfreedman@gmail.com', False,
         'mail to yourself from an unnamed client'),
        ('geoff.c.freedman updates <a@x.ivz>', 'geoffcfreedman@gmail.com', False,
         'whole name must equal the local part, never contain it'),
        ('Geoff C Freedman <a@x.ivz>', 'geoffcfreedman@gmail.com', False,
         'a real name with spaces is Signal 10, not an address used as a name'),
        ('GEOFF.C.FREEDMAN <a@x.ivz>', 'geoffcfreedman@gmail.com', True, 'case-folded'),
        ('Joe <a@x.ivz>', 'joe@example.com', False, 'under 5 characters'),
        ('alice.smith <a@x.ivz>', 'geoffcfreedman@gmail.com', False, 'someone else'),
        ('geoff.c.freedman@gmail.com <a@x.ivz>', 'geoffcfreedman@gmail.com', True,
         'the full address as the name is the same tell'),
        ('geoffcfreedman+alert <a@x.ivz>', 'geoffcfreedman@gmail.com', True, '+tag cut'),
        ('geoff.c.freedman <geoff.c.freedman.work@gmail.com>', 'geoffcfreedman@gmail.com', False,
         'the user\'s own second account carries the name in its local part'),
    ]:
        sig, _, _ = analyze_email('hello', frm, False, raw=_name_raw(frm, delivered=delivered))
        check(f'2g display name {frm!r} -> {expect}',
              ('recipient_address_as_name' in sig['matched_patterns']) == expect, why)
    # Review finding: a no-name webmail account writing to the same person's
    # work address. The name equals a To local part, not the recipient's.
    frm = 'jsmith <jsmith1987@yahoo.com>'
    sig, _, _ = analyze_email('hello', frm, False, raw=_name_raw(
        frm, to='geoffcfreedman@gmail.com, jsmith@work.com'))
    check('2g ignores a name matching some OTHER To recipient',
          'recipient_address_as_name' not in sig['matched_patterns'],
          'only the mailbox that received it (Delivered-To) counts')

    # Rule 11 deletes in production: the Python cascade carries only a comment,
    # so pin the shipped DESTRUCTIVE_RULES list itself (Disposition.gs).
    _disp = (Path(__file__).parent.parent / 'src' / 'Disposition.gs').read_text()
    _m = re.search(r"const DESTRUCTIVE_RULES = \[(.*?)\];", _disp, re.S)
    check('Rule 11 is in the shipped DESTRUCTIVE_RULES (it deletes)',
          bool(_m) and "'Rule 11'" in _m.group(1))
    check('Rules 7 and 9 are NOT in DESTRUCTIVE_RULES (they quarantine)',
          bool(_m) and "'Rule 7'" not in _m.group(1) and "'Rule 9'" not in _m.group(1))

    # Signal 14 (v6.81.0): the JS side pins every conjunct in test_disposition.js;
    # the mirror needs its own, or a phrase or count changed in one language only
    # passes parity (the one fixture sits nowhere near a boundary).
    check('SPONSORED_AD_PATTERNS loaded from the source: five, in order',
          len(SPONSORED_AD_PATTERNS) == 5 and
          [bool(p.search(x)) for p, x in zip(SPONSORED_AD_PATTERNS, [
              'this is an advertisement', 'promotional messages from this advertiser',
              'sponsored content', 'sponsored by', 'ad by'])] == [True] * 5,
          str([p.pattern for p in SPONSORED_AD_PATTERNS]))
    check('credit patterns: 3 is the tight label, 4 also takes "ad by"',
          not SPONSORED_AD_PATTERNS[3].search('ad by') and SPONSORED_AD_PATTERNS[4].search('sponsored by') and
          SPONSORED_AD_PATTERNS[4].search('ad by') and not SPONSORED_AD_PATTERNS[4].search('promoted by'))
    # v6.83.0 review: split() splices capture groups into its result, which would
    # corrupt every count. Pin "none" so nobody adds one.
    check('SPONSORED_AD_PATTERNS have no capture groups (split-based counting)',
          all(p.groups == 0 for p in SPONSORED_AD_PATTERNS))
    check('ad-text fold table pinned (mirror of AD_CONFUSABLES in Text.gs)',
          _AD_CONFUSABLES_FROM == '\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u03bf\u03bd\u03b9\u03c1' and
          len(_AD_CONFUSABLES_FROM) == len(_AD_CONFUSABLES_TO) == 15)
    _DISC = 'This is an advertisement.'
    _ADV = 'If you no longer wish to receive promotional messages from this advertiser, please unsubscribe below.'
    _HEAD = 'Sponsored Content'
    _CRED = 'Sponsored by A. Sponsored by B.'
    _CRED3 = _CRED + ' Sponsored by C.'
    _MILL = 'Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>'
    _MILL_RAW = 'Reply-To: support@trendwatcherslab.com\r\n\r\nx'
    def _s14(body='', html='', frm=_MILL, raw=_MILL_RAW):
        sig, _, _ = analyze_email('hello', frm, False, body=body, html=html, raw=raw)
        return sig['sponsored_ad_template']
    for body, expect, why in [
        (f'{_DISC} {_ADV} {_HEAD} {_CRED}', True, 'strict: disclaimer, sentence, heading, credit twice'),
        (f'{_DISC}\n\n{_ADV}\n{_HEAD}\u00a0 Sponsored\tby A. Sponsored   by B.', True, 'whitespace is collapsed'),
        (f'THIS IS AN ADVERTISEMENT. {_ADV.upper()} SPONSORED CONTENT sponsored BY A. Sponsored by B.', True, 'case-insensitive'),
        (f'This is a paid advertisement. {_HEAD} {_CRED3}', True, 'relay: paid-ad wording, no advertiser sentence (the AutoCamp miss)'),
        (f'This is a paid ad. {_HEAD} {_CRED3}', True, 'relay: "paid ad"'),
        (f'{_DISC} Sponsored Stories {_CRED3}', True, 'relay: "sponsored stories" heading'),
        (f'{_ADV} {_HEAD} {_CRED}', False, 'no disclaimer'),
        (f'{_DISC} {_ADV} {_CRED}', False, 'no sponsor block heading'),
        (f'{_DISC} {_ADV} {_HEAD} Sponsored by A.', False, 'only one credit line'),
        (f'{_DISC} {_ADV} {_HEAD}', False, 'no credit lines'),
        ('Morning digest. Sponsored by Acme. Sponsored by Globex.', False, 'a newsletter with sponsors only'),
        (f'This is an ad hoc group. This is an ad hoc thing. {_HEAD} {_CRED}', False, '"ad hoc" is not a disclaimer (review bug)'),
        (f'This is an adventure. {_HEAD} {_CRED}', False, '"adventure" is not a disclaimer'),
        (f'{_DISC} S\u200bponsored Content S\u200bponsored by A. Spon\u200bsored by B. {_ADV}', True, 'zero-width characters inside words are stripped'),
        (f'{_DISC} {_ADV} Sponsored&nbsp;Content Sponsored&#160;by A. Sponsored&nbsp;by B.', True, 'entities are decoded (review evasion)'),
        (f'{_DISC} {_ADV} Sponsored\u2009Content Sponsored\u202fby A. Sponsored\u3000by B.', True, 'thin/narrow/ideographic spaces are collapsed'),
        (f'This is an ad. {_HEAD} {_CRED3}', True, 'relay: the short form ends its clause'),
        (f'{_DISC} {_ADV} {_HEAD} Ad by A. Ad by B.', True, 'strict: the "Ad by" credit label (the 2026-10-26 miss)'),
        (f'{_DISC} {_ADV} {_HEAD} AD  BY A. ad-by B.', True, 'strict: case, double space and hyphen in the credit label'),
        (f'{_DISC} {_ADV} {_HEAD} Ad by A.', False, 'strict: one "Ad by" credit is not enough'),
        (f'{_DISC} {_HEAD} Ad by A. Ad by B. Ad by C.', False, 'relay keeps the TIGHT label: three "Ad by" credits + relay sender, no sentence'),
        (f'{_DISC} {_ADV} {_HEAD} Pre-ad by A. Pre-ad by B.', False, 'a leading hyphen is not an "ad by" label'),
        (f'{_DISC} {_ADV} {_HEAD} 1ad by A. 2ad by B.', False, 'a digit before "ad by" is not a label'),
        (f'{_DISC} {_ADV} {_HEAD} Bad by A. Head by B. Read by C.', False, 'word-internal "ad by" is not a credit'),
        (f'{_DISC} {_ADV} {_HEAD} Promoted by A. Promoted by B.', False, '"promoted by" is ordinary English, not a credit label'),
        (f'This is an ad {_HEAD} {_CRED3}', False, 'short form with nothing ending the clause (ad + more words)'),
        (f'This is an ad-free edition. {_HEAD} {_CRED3}', False, 'REVIEW: "ad-free" is not a disclaimer'),
        (f'This is an ad blocker tip. {_HEAD} {_CRED3}', False, 'REVIEW: "ad blocker" is not a disclaimer'),
        (f'This is an ad-supported site. {_HEAD} {_CRED3}', False, 'REVIEW: "ad-supported" is not a disclaimer'),
        (f'This is an advertisement-free issue. {_HEAD} {_CRED3}', False, 'REVIEW: "advertisement-free" is not a disclaimer'),
        (f'This is an advertisement blocker. {_HEAD} {_CRED3}', False, 'REVIEW: "advertisement blocker" is not a disclaimer'),
        (f'This is a paid advertisement. {_HEAD} {_CRED}', False, 'relay needs THREE credits (two is the strict count only)'),
        (f'This is a paid advertisement. Sponsored-Content Sponsored-by A. Sponsored\u2011by B. Sponsored\u2011by C.', True, 'REVIEW: hyphens, incl. U+2011, stand for the space'),
        (f'{_DISC} {_ADV} {_HEAD} Sp\u043ensored by A. Sp\u043ensored by B.', True, 'REVIEW: Cyrillic o in "sponsored" is folded'),
        (f'{_DISC} {_ADV} \uff33ponsored Content \uff33ponsored by A. \uff33ponsored by B.', True, 'REVIEW: full-width letters via NFKC'),
    ]:
        check(f'14 body {body[:46]!r} -> {expect}', _s14(body=body) == expect, why)
    # The review's editorial shapes: they carry the heading, credits and disclaimers
    # but neither the advertiser sentence nor the relay sender shape.
    _EDITORIAL = 'Jane <hello@morningdigest.com>'
    _EDITORIAL_RAW = 'Reply-To: hello@morningdigest.com\r\n\r\nx'
    for body, why in [
        (f'{_DISC} {_DISC} {_HEAD} {_CRED}', 'two labelled ad blocks (the draft "disclaimer twice" branch)'),
        (f'Sponsored Stories. This is an ad. This is an ad. {_CRED}', 'Taboola/Outbrain module with two labels'),
        (f'Sponsored Content from around the web. {_CRED} {_DISC}', 'a Taboola-style module with a disclaimer'),
        (f'TOGETHER WITH ACME. {_HEAD}: {_CRED} {_DISC} You are receiving this because you subscribed.', 'a Morning-Brew sponsor block'),
    ]:
        check(f'14 editorial {body[:40]!r} does not fire', not _s14(body=body, frm=_EDITORIAL, raw=_EDITORIAL_RAW), why)
    # The relay gate, one condition at a time (each alone must flip the result).
    _PAID = f'This is a paid advertisement. {_HEAD} {_CRED3}'
    for frm, raw, expect, why in [
        (_MILL, _MILL_RAW, True, 'the real shape'),
        (_MILL, 'Reply-To: Support <support@trendwatcherslab.com>\r\n\r\nx', True, 'Reply-To with a display name'),
        (_MILL.upper(), _MILL_RAW.upper(), True, 'case-insensitive'),
        (_MILL, 'X-Other: 1\r\n\r\nx', False, 'no Reply-To'),
        (_MILL, 'Reply-To: support@other.com\r\n\r\nx', False, 'Reply-To not the brand embedded in the local part'),
        (_MILL, 'Reply-To: support@email.cyberimpact.com\r\n\r\nx', False, 'Reply-To on the sender\'s own domain'),
        ('Lab <cole@email.cyberimpact.com>', _MILL_RAW, False, 'local part does not end in the Reply-To domain'),
        ('Lab <xtrendwatcherslab.com@email.cyberimpact.com>', _MILL_RAW, False, 'suffix without the dot boundary'),
        ('Lab <trendwatcherslab.com@email.cyberimpact.com>', _MILL_RAW, True, 'local part IS the Reply-To domain'),
        (_MILL, 'Reply-To: support@localhost\r\n\r\nx', False, 'Reply-To host has no dot'),
        (_MILL, 'Body: x\r\n\r\nReply-To: support@trendwatcherslab.com', False, 'Reply-To only in the body, not the headers'),
    ]:
        check(f'14 relay gate: {why} -> {expect}', _s14(body=_PAID, frm=frm, raw=raw) == expect)
    for hdrs, expect, why in [
        ('Reply-To: support@trendwatcherslab.com, other@x.org', True, 'list, brand first'),
        ('Reply-To: other@x.org, support@trendwatcherslab.com', False, 'list, brand second'),
        ('Reply-To: a@x.org\r\nReply-To: support@trendwatcherslab.com', False, 'duplicate header uses the first'),
        ('Reply-To: support@trendwatcherslab.c\u00f6m', False, 'non-ASCII host'),
        ('Reply-To: support@trendwatcherslab.com,\r\n other@x.org', True, 'folded header'),
    ]:
        check(f'14 Reply-To table (mirrors test_disposition.js): {why} -> {expect}',
              _s14(body=_PAID, raw=hdrs + '\r\n\r\nhi') == expect)
    _FULL_HTML = (f'<p><b>{_DISC}</b></p><p><i>{_ADV}</i></p><b>{_HEAD}</b>'
                  '<i>Sponsored by <b>A</b></i><i>Sponsored by <b>B</b></i>')
    check('14 fires from the tag-stripped HTML when the plain body lacks it',
          _s14(body='hello', html=_FULL_HTML) is True)
    check('14 REVIEW: a tag INSIDE a word is glued back (tags-deleted view)',
          _s14(body='hello', html=_FULL_HTML.replace('Sponsored by <b>A', 'Spon<b></b>sored by <b>A')
                                         .replace('Sponsored Content', 'Sponsored Con<i></i>tent')
                                         .replace('This is an advertisement', 'This is an adver<span></span>tisement')) is True)
    for ws in ('\u2009', '\u3000', '\u202f', '\ufeff', '\u2028'):
        check(f'14 HTML path collapses U+{ord(ws):04X} like the JS stripHtmlTags',
              _s14(body='hello', html=_FULL_HTML.replace('Sponsored by', f'Sponsored{ws}by')) is True)
    check('14 strict shape reads the body only: no sender condition',
          _s14(body=f'{_DISC} {_ADV} {_HEAD} {_CRED}', frm='Jane <jane@gmail.com>', raw='') is True)

    # Signal 15 (v6.86.0): mirrors the JS table in test_disposition.js.
    _MILLF = 'Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>'
    def _s15(frm=_MILLF, reply=None):
        raw = (f'{reply}\r\n' if reply else '') + '\r\nhi'
        sig, _, _ = analyze_email('Your free report is ready', frm, False, body='hello', raw=raw)
        return sig['blacklisted_relay_identity']
    _RT = 'Reply-To: support@trendwatcherslab.com'
    for frm, reply, expect, why in [
        (_MILLF, _RT, True, 'the mill'),
        (_MILLF, None, False, 'no Reply-To'),
        (_MILLF, 'Reply-To: support@other.org', False, 'Reply-To on an unrelated host'),
        ('Pat <pat@gmail.com>', _RT, False, 'a colleague on Gmail (the Reply-To-alone false positive)'),
        ('A Friend <friend@example.org>', _RT, False, 'someone forwarding a mill mail'),
        ('x <x@trendwatcherslab.com>', _RT, False, 'the mill sending from its own domain is not relay-shaped'),
        ('X <xtrendwatcherslab.com@email.cyberimpact.com>', _RT, False, 'the mailbox must end with ".<host>" (no dot boundary)'),
        ('x <x.trendwatcherslab.com@trendwatcherslab.com>', _RT, False, 'a mailbox embedding its OWN sending domain is not behind a relay'),
        ('Local News <localnews.ca@email.cyberimpact.com>', 'Reply-To: info@localnews.ca', False, 'an unlisted ESP tenant'),
        ('x <a.nottrendwatcherslab.com@email.cyberimpact.com>', 'Reply-To: help@nottrendwatcherslab.com', False, 'look-alike host'),
        ('Someone <someone@email.cyberimpact.com>', _RT, False, 'mailbox does not embed the Reply-To host'),
        ('x <ivy.help.trendwatcherslab.com@email.cyberimpact.com>', 'Reply-To: help@help.trendwatcherslab.com', True, 'subdomain tenant (suffix match)'),
        (_MILLF, 'Reply-To: a@decoy.com, support@trendwatcherslab.com', True, 'a decoy first does not hide it'),
        (_MILLF, 'Reply-To: support@trendwatcherslab.com.', True, 'trailing dot stripped'),
        ('X <Ivy.Hart.TrendWatchersLab.com@Email.Cyberimpact.com>', 'REPLY-TO: Support@TrendWatchersLab.COM', True, 'case-insensitive'),
        ('A <news.financebuzzfans.org@relay.esp.com>', 'Reply-To: hi@financebuzzfans.org', False, 'a dotless entry (financebuzz) must not match financebuzzfans.org'),
        ('Z <realinvestorplace.co.uk@email.cyberimpact.com>', 'Reply-To: info@realinvestorplace.co.uk', False, 'a dotless entry (investorplace) must not match inside a longer host'),
        (_MILLF, 'Reply-To: ' + 'a@b.c, ' * 12 + 'support@trendwatcherslab.com', True, '11+ decoys do not hide it (no count cap)'),
        (_MILLF, 'Reply-To: support@trendwatcherslab.com\u200b', True, 'a zero-width space after the host'),
        (_MILLF, 'Reply-To : support@trendwatcherslab.com', False, 'KNOWN GAP: whitespace before the colon'),
        ('Cole <cole@email.cyberimpact.com>', _RT, False, 'KNOWN GAP: a mailbox that stops embedding the brand host'),
        ('x <a.trendwatcherslab.com@email.cyberimpact.com>', 'Reply-To: s@help.trendwatcherslab.com', False, 'KNOWN GAP: Reply-To on a subdomain, mailbox embeds the parent'),
        (_MILLF, 'Reply-To: a@decoy.com\r\nReply-To: support@trendwatcherslab.com', False, 'KNOWN GAP: second Reply-To line not read'),
        (_MILLF, 'Reply-To: "' + 'a' * 190 + '" <support@trendwatcherslab.com>', False, 'KNOWN GAP: 200-char cap truncates the address'),
    ]:
        check(f'15 {frm[:34]!r} / {(reply or "-")[:34]!r} -> {expect}', _s15(frm, reply) == expect, why)
    check('15 trendwatcherslab.com is on the shipped blacklist (source defaults)',
          'trendwatcherslab.com' in BLACKLISTED_DOMAINS)

    # Signal 15 BURNER shape (v6.118.0): mirrors the JS table in test_disposition.js.
    _LU = 'List-Unsubscribe: <https://stats.sender.net/trx_unsubscribe/x>'
    def _b15(frm, reply, lu=True):
        raw = (f'{reply}\r\n' if reply else '') + (f'{_LU}\r\n' if lu else '') + '\r\nhi'
        sig, _, _ = analyze_email('Alex, a note about your initiative', frm, False, body='hello', raw=raw)
        return sig['blacklisted_relay_identity']
    _SAM, _BRT = 'Sam Oke <samoke@careergrowthprogress.com>', 'Reply-To: Sam Oke <sam@career-growth.co>'
    _BARE = 'Reply-To: sam@career-growth.co'
    _SO = 'Sam Oke <sam@careergrowthhq.com>'
    for frm, reply, lu, expect, why in [
        (_SAM, _BRT, True, True, 'the miss (burner also blacklisted)'),
        (_SO, _BRT, True, True, 'a rotated burner that is NOT listed'),
        ('Sam Oke <sam@growthpathmentor.com>', _BRT, True, True, 'a burner that does not extend the brand'),
        ('Sam Oke <sam@careergrowth.net>', _BRT, True, True, 'TLD-only rotation'),
        ('"Sam  Oke" <sam@careergrowthhq.com>', 'Reply-To: "sam oke" <SAM@CAREER-GROWTH.CO>', True, True, 'persona as letters, case-folded'),
        (_SO, 'Reply-To: a@decoy.com, Sam Oke <sam@career-growth.co>', True, True, 'a bare decoy first'),
        (_SO, _BRT, False, False, 'no List-Unsubscribe'),
        (_SO, _BARE, True, False, 'KNOWN GAP: no Reply-To name'),
        ('Jo Lee <jo@careergrowthhq.com>', _BRT, True, False, 'KNOWN GAP: a different Reply-To name'),
        ('Sam <sam@careergrowthhq.com>', 'Reply-To: Sam <sam@career-growth.co>', True, False, 'persona under 4 letters'),
        ('Sam Oke <pat@gmail.com>', _BRT, True, False, 'free mail From'),
        ('Sam Oke <list@mail.beehiiv.com>', _BRT, True, False, 'shared sending host'),
        ('Sam Oke <sam@news.career-growth.co>', _BRT, True, False, 'same registrable root'),
        (_SO, 'Reply-To: Sam Oke <sam@career-growth.com>', True, False, 'Reply-To brand not listed'),
        ('Disney+ <news@disneyplus.com>', 'Reply-To: Disney+ <help@disney.com>', True, False, 'legitimate sub-brand pair'),
        (_SO, 'Reply-To: Sam Oke <sam@x.investorplace.com>', True, False, 'dotless entry never counts'),
        ('Stripe <receipts+acct_1Abc@stripe.com>', 'Reply-To: support@monevex.com', True, False, 'R2: Stripe receipt'),
        ('Paddle <help@paddle.com>', 'Reply-To: Sharp Edge Lab <billing@sharpedgelab.com>', True, False, 'R2: Paddle refund'),
        ('Monevex Support <support@monevex.zohodesk.com>', 'Reply-To: support@monevex.com', True, False, 'R2: help-desk reply'),
        ('Calendly <notifications@calendly.com>', _BRT, True, False, 'R2: Calendly booking'),
        ('Wix Forms <no-reply@crm.wix.com>', _BRT, True, False, 'R2: contact-form notice'),
        ('Sam Oke via Jobs-L <jobs-l@lists.university.edu>', _BRT, True, False, 'R2: Mailman list on its own domain'),
        ('FinCon <hello@fincon.com>', 'Reply-To: events@fincon.com, partners@monevex.com', True, False, 'R2: co-send'),
    ]:
        check(f'15 burner: {why} -> {expect}', _b15(frm, reply, lu) == expect)
    for h, want in [('a.b.example.com', 'example.com'), ('example.co.uk', 'example.co.uk'),
                    ('mail.example.co.uk', 'example.co.uk'), ('x.career-growth.co', 'career-growth.co'),
                    ('example', 'example'), ('', '')]:
        check(f'_registrable_root {h!r} -> {want!r} (mirrors the JS table)', _registrable_root(h) == want)
    for v, want in [('Sam Oke <sam@x.co>', 'samoke'), ('"Oke, Sam" <sam@x.co>', 'okesam'), ('sam@x.co', ''),
                    ('<sam@x.co>', ''), ('Sam Oke <sam@x.co>, a@b.c', 'samoke'),
                    ('Zo\u00eb \u00c5ngstr\u00f6m <z@x.se>', 'zongstrm'), ('\u5c71\u7530 <y@x.jp>', ''),
                    ('', ''), (None, '')]:
        check(f'_persona_name_key {v!r} -> {want!r} (mirrors the JS table)', _persona_name_key(v) == want)
    for d, want in [('mail.beehiiv.com', True), ('gmail.com', True), ('x.onmicrosoft.com', True),
                    ('email.cyberimpact.com', True), ('foolsubs.com', False), ('notbeehiiv.com', False),
                    ('careergrowthprogress.com', False), ('', False)]:
        check(f'_is_shared_sender_host {d!r} -> {want} (mirrors the JS table)', _is_shared_sender_host(d) == want)

    # Signal 13 thresholds: the JS side pins these in test_disposition.js; the
    # mirror needs its own, or a constant changed in one language only passes
    # parity (no corpus fixture sits near a threshold).
    def _s13(body, to='x@y.com', delivered='me@gmail.com', cc='',
             frm='A <a@gmail.com>', attach=True):
        raw = ((f'Delivered-To: {delivered}\r\n' if delivered else '') +
               f'To: {to}\r\n' + (f'Cc: {cc}\r\n' if cc else '') + '\r\n' + body)
        sig, _, _ = analyze_email('hi', frm, False, body=body, has_attachment=attach, raw=raw)
        return sig['attachment_payload_scam']
    check('13 fires on a Bcc\'d 40-letter ALL-CAPS note', _s13('A' * 40))
    check('13: 39 letters does not fire', not _s13('A' * 39))
    check('13: exactly 70% upper fires', _s13('A' * 28 + 'a' * 12))
    check('13: just under 70% upper does not fire', not _s13('A' * 27 + 'a' * 13))
    check('13: exactly 1500 chars fires', _s13('A' * 1500))
    check('13: 1501 chars does not fire', not _s13('A' * 1501))
    check('13: cased astral letters count as letters (Deseret, 40 upper)', _s13('\U00010400' * 40))
    check('13: astral lower-case drags the ratio down (28 upper / 12 lower fires, 27/13 not)',
          _s13('\U00010400' * 28 + '\U00010428' * 12) and
          not _s13('\U00010400' * 27 + '\U00010428' * 13))
    check('13: length counts UTF-16 units (751 astral chars = 1502 units > 1500)',
          not _s13('\U00010400' * 751) and _s13('\U00010400' * 750))
    check('13: a link does not fire', not _s13('A' * 40 + ' HTTP://X.COM'))
    check('13: a www. link does not fire', not _s13('A' * 40 + ' WWW.X.COM'))
    check('13: no attachment does not fire', not _s13('A' * 40, attach=False))
    check('13: recipient in To does not fire', not _s13('A' * 40, to='Me <me@gmail.com>'))
    check('13: recipient in Cc does not fire', not _s13('A' * 40, cc='me@gmail.com'))
    check('13: no Delivered-To does not fire', not _s13('A' * 40, delivered=''))
    check('13: non-free-mail sender does not fire', not _s13('A' * 40, frm='A <a@charity.org>'))

    print()
    print(f'Edge case results: {passed} passed, {failed} failed')
    return failed == 0


# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    """
    Run all test phases and exit with appropriate code for CI.

    Executes seven phases in order, failing fast on critical errors:
        Phase 0: Parser self-tests — verifies JS→Python extraction before anything else.
        Phase 1: Gmail API method validation — fails fast because there's no
                 point testing detection if the deployed code will crash on
                 bad API calls.
        Phase 2: Spam detection against spam_examples/.
        Phase 3: Scam detection against scam_examples/.
        Phase 4: Ham verification against ham_examples/.
        Phase 5: Edge cases — robustness against malformed/boundary inputs.
        Phase 6: Performance — informational timing benchmark (not pass/fail).

    Exits 0 if all phases pass, 1 if any phase fails.
    """
    # ── Phase 0: Parser Self-Tests ─────────────────────────────────────────
    # Run before detection tests so a parser bug is diagnosed correctly.
    # If the parser is broken, detection failures are misdiagnosed as pattern
    # problems — waste of debugging time.
    print('=' * 80)
    print('Parser Self-Tests')
    print('=' * 80)
    if not run_parser_tests():
        print('\nFix the parser before running detection tests.')
        sys.exit(1)
    print()

    # ── Phase 1: Gmail API Method Validation ───────────────────────────────
    # Fail fast: if the source code calls nonexistent Gmail methods, stop here.
    # No point running detection tests if the deployment would crash anyway.
    print('=' * 80)
    print('Gmail API Method Validation')
    print('=' * 80)
    api_errors = validate_api_methods()
    if api_errors:
        print('❌ INVALID API METHODS FOUND IN the .gs source:')
        for err in api_errors:
            print(err)
        print()
        print('Fix these before deploying — these methods will fail at runtime.')
        print('=' * 80)
        sys.exit(1)
    else:
        print('✅ All Gmail API method calls are valid')
    print()

    # ── Phase 2: Spam Detection ────────────────────────────────────────────
    # Every .eml in spam_examples/ must be correctly flagged as spam.
    spam_dir = Path(__file__).parent / 'spam_examples'

    if not spam_dir.exists():
        print(f"ERROR: spam_examples directory not found at {spam_dir}")
        sys.exit(1)

    passed, failed, spam_failures = run_spam_tests(spam_dir)

    # Collect parsed email tuples for the performance benchmark (Phase 6)
    all_email_tuples = []
    for filepath in sorted([f for f in spam_dir.iterdir() if f.suffix == '.eml']):
        all_email_tuples.append(parse_eml(filepath))

    # ── Phase 3: Scam Detection ────────────────────────────────────────────
    # Every .eml in scam_examples/ must be correctly flagged as spam.
    # Scam examples cover attack vectors that evade text-pattern rules (e.g.
    # empty subject + attachment payload delivery).
    scam_dir = Path(__file__).parent / 'scam_examples'
    scam_passed = 0
    scam_failed = 0
    scam_failures = []

    if scam_dir.exists():
        scam_passed, scam_failed, scam_failures = run_spam_tests(scam_dir, label='Scam')
        for filepath in sorted([f for f in scam_dir.iterdir() if f.suffix == '.eml']):
            all_email_tuples.append(parse_eml(filepath))

    # ── Phase 4: Ham Verification ──────────────────────────────────────────
    # Every .eml in ham_examples/ must NOT be flagged (no false positives).
    ham_dir = Path(__file__).parent / 'ham_examples'
    ham_passed = 0
    ham_total = 0
    ham_false_positives = []

    if ham_dir.exists():
        ham_passed, ham_total, ham_false_positives = run_ham_tests(ham_dir)
        for filepath in sorted([f for f in ham_dir.iterdir() if f.suffix == '.eml']):
            all_email_tuples.append(parse_eml(filepath))

    # ── Phase 5: Edge Case Tests ───────────────────────────────────────────
    # Robustness checks: malformed inputs, boundary values, spoofing attempts.
    # These catch crashes and mis-classifications that .eml tests can't cover.
    print()
    edge_cases_passed = run_edge_case_tests()

    # ── Phase 7: JS/Python Signal Parity ───────────────────────────────────
    # Everything above tests the Python MIRROR. This is the only phase that
    # asserts the mirror still matches the JavaScript that actually ships.
    print()
    parity_passed = run_parity_tests()

    # ── Final Summary ──────────────────────────────────────────────────────
    # Aggregate results from all phases and determine exit code for CI
    print('\n' + '=' * 80)
    print('FINAL RESULTS')
    print('=' * 80)

    all_good = True

    # Report any missed spam (false negatives)
    if spam_failures:
        print(f'❌ SPAM MISSED: {len(spam_failures)}')
        for f in spam_failures:
            print(f'   - {f["file"]}: {f["subject"][:50]}')
        all_good = False
    else:
        print(f'✅ SPAM: {passed}/{passed + failed} detected (100%)')

    # Report any missed scams (false negatives)
    if scam_failures:
        print(f'❌ SCAMS MISSED: {len(scam_failures)}')
        for f in scam_failures:
            print(f'   - {f["file"]}: {f["subject"][:50]}')
        all_good = False
    elif scam_dir.exists():
        print(f'✅ SCAM: {scam_passed}/{scam_passed + scam_failed} detected (100%)')

    # Report any wrongly flagged ham (false positives)
    if ham_false_positives:
        print(f'❌ FALSE POSITIVES: {len(ham_false_positives)}')
        for f in ham_false_positives:
            print(f'   - {f["file"]}: {f["subject"][:50]}')
        all_good = False
    elif ham_total > 0:
        print(f'✅ HAM: {ham_passed}/{ham_total} correctly allowed (0% false positives)')

    # Report parity, then edge case, results
    if not parity_passed:
        print('❌ JS/PYTHON PARITY: the Python mirror has diverged from '
              'the .gs source')
        all_good = False
    else:
        print('✅ PARITY: Python mirror matches the shipped JavaScript')

    if not edge_cases_passed:
        print('❌ EDGE CASES: one or more edge case tests failed')
        all_good = False
    else:
        print('✅ EDGE CASES: all passed')

    # ── Phase 6: Performance Benchmark ────────────────────────────────────
    # Informational only — does not affect pass/fail.
    print()
    run_performance_tests(all_email_tuples)

    # Exit 0 for CI success, 1 for failure
    if all_good:
        print('\n🎉 ALL TESTS PASSED!')
        sys.exit(0)
    else:
        print('\n💥 TESTS FAILED!')
        sys.exit(1)


if __name__ == '__main__':
    main()

/**
 * Link-graph tests — URL host parsing, domain matching and Signal 7.
 *
 * Runs against the REAL shipped source — every file in sources.json,
 * concatenated as Apps Script concatenates them — in a `vm` context.
 * The Python harness mirrors these helpers in Python (see the Link-Graph
 * Helpers section in tests/test_spam_detector.py); that mirror could drift
 * without the suite noticing, so these assertions exercise the shipped
 * JavaScript directly.
 *
 * Every row below corresponds to a real bypass or false positive, most of them
 * found by review AFTER the code shipped. Keep it that way: add the row first,
 * watch it fail, then fix.
 *
 * Run: node tests/test_link_graph.js
 */
'use strict';
const vm = require('vm');
const path = require('path');

const ctx = {
  console,
  Logger: { log() {} },
  PropertiesService: {
    getScriptProperties: () => ({ getProperty: () => null, setProperty() {} })
  }
};
vm.createContext(ctx);
// Every file in sources.json, concatenated as Apps Script concatenates them.
new vm.Script(require(path.join(__dirname, '..', 'scripts', 'sources.js')).concatSource())
  .runInContext(ctx);

let failures = 0, passed = 0;
function check(desc, got, want) {
  const ok = got === want;
  if (ok) { passed++; console.log('  ✅ ' + desc); }
  else { failures++; console.log('  ❌ ' + desc + ' = ' + got + ' (want ' + want + ')'); }
}
/** Build a one-anchor HTML body and ask whether Signal 7 fires. */
const cta = (text, href, sender) =>
  ctx.hasBrandMismatchedCta('<a href="' + href + '">' + text + '</a>', sender);

// ---------------------------------------------------------------------------
console.log('\n=== extractUrlHost: bypass table ===');
[
  ['https://cptlbpolicy.com/',        'cptlbpolicy.com'],
  // userinfo — browsers resolve these to the host AFTER the last '@'
  ['https://docusign.net@evil.com/',  'evil.com'],
  ['https://a@b@evil.com/',           'evil.com'],
  // suffix / prefix confusion
  ['https://docusign.net.evil.com/',  'docusign.net.evil.com'],
  ['https://EU.DocuSign.NET:443/x',   'eu.docusign.net'],
  ['https://docusign.net./',          'docusign.net'],
  // scheme handling
  ['//docusign.net/x',                'docusign.net'],
  ['https:evil.com',                  'evil.com'],
  ['https:\\\\evil.com',              'evil.com'],
  ['https://ev\til.com',              'evil.com'],
  ['mailto:x@docusign.net',           ''],
  ['javascript:alert(1)',             ''],
  ['#anchor',                         ''],
  ['/relative/path',                  ''],
  ['',                                ''],
  ['https://[2001:db8::1]:8443/x',    '[2001:db8::1]']
].forEach(([href, want]) => check('extractUrlHost(' + JSON.stringify(href) + ')',
                                  ctx.extractUrlHost(href), want));

console.log('\n=== hostMatchesDomain: exact-or-dot-suffix only ===');
[
  ['docusign.net',          'docusign.net', true],
  ['eu.docusign.net',       'docusign.net', true],
  ['notdocusign.net',       'docusign.net', false],   // prefix bug
  ['docusign.net.evil.com', 'docusign.net', false],   // suffix bug
  ['evil.com',              'docusign.net', false]
].forEach(([h, d, want]) =>
  check('hostMatchesDomain(' + h + ', ' + d + ')', ctx.hostMatchesDomain(h, d), want));

console.log('\n=== addressMatchesDomain: the local part is attacker-chosen ===');
[
  // Substring entries must test the HOST only. Matching the full address made
  // 'dragonfly' whitelist any sender who picked that local part, and
  // 'financebuzz' blacklist (i.e. permanently delete) a legitimate one.
  ['dragonfly@attacker.tld',           'dragonfly',            false],
  ['a@dragonfly-evil.ru',              'dragonfly',            true],
  ['financebuzz@realcompany.com',      'financebuzz',          false],
  ['x@news.financebuzz.com',           'financebuzz',          true],
  // '@' entries must end on a domain-label boundary
  ['customerservice@stanley-evil.com', 'customerservice@stan', false],
  ['customerservice@stan.com',         'customerservice@stan', true],
  // dot-bearing entries are strict
  ['mail@linkedin.com.secure-login.top', 'linkedin.com',       false],
  ['a@notlinkedin.com',                  'linkedin.com',       false],
  ['news@e.linkedin.com',                'linkedin.com',       true]
].forEach(([a, d, want]) =>
  check('addressMatchesDomain(' + a + ', ' + d + ')', ctx.addressMatchesDomain(a, d), want));

console.log('\n=== appleRelayOriginHost: decode only the observed shape ===');
[
  ['info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@icloud.com', 'truesanity.com'],
  ['bounce-kl_27525905172-kl_101101m8kn7s86yr7ky2-h-0c5d083e07=2_at_send_truesanity_com_wrf25aa9mmkwad_0am62987@icloud.com', 'send.truesanity.com'],
  ['toktok_at_info_glovoapp_com_h7tf2tnbqw_23efc3dd@privaterelay.appleid.com', 'info.glovoapp.com'],
  ['first_last_at_shop_co_uk_abc123_def456@icloud.com', 'shop.co.uk'],
  ['info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@icloud.com.evil.net', ''],
  ['info_at_truesanity_com_wrf2a0a8mmkw82_a1m62987@gmail.com', ''],
  ['geoff@icloud.com', ''],
  ['info_at_truesanity_com@icloud.com', ''],
  ['info_at_com_aaa_bbb@icloud.com', ''],
  ['_at_truesanity_com_aaa_bbb@icloud.com', ''],
  ['x_at_truesanity_com_aaa_b-b@icloud.com', ''],
  ['x_at_host_123_aaa_bbb@icloud.com', '']
].forEach(([a, want]) =>
  check('appleRelayOriginHost(' + a + ')', ctx.appleRelayOriginHost(a), want));

console.log('\n=== Signal 7: fires on real lures ===');
check('the original Capital B lure',
      cta('VIEW IN DOCUSIGN→', 'https://cptlbpolicy.com/', 'info@cptlbnews.press'), true);
check('entity-obfuscated brand (D&#111;cu&shy;Sign)',
      ctx.hasBrandMismatchedCta(
        '<a href="https://evil.com/">Open D&#111;cu&shy;Sign</a>', 'a@b.com'), true);
check('brand split across nested elements',
      ctx.hasBrandMismatchedCta(
        '<a href="https://evil.com/">View <span>Docu</span><span>Sign</span></a>',
        'a@b.com'), true);
check('userinfo-disguised host',
      cta('Review in DocuSign', 'https://docusign.net@evil.com/', 'a@b.com'), true);
// One CNAME on an attacker-owned domain used to defeat the signal entirely.
['r', 'go', 'click', 't', 'e', 'em', 'link', 'url'].forEach(l =>
  check('tracker label on attacker domain: ' + l + '.cptlbpolicy.com',
        cta('VIEW IN DOCUSIGN', 'https://' + l + '.cptlbpolicy.com/',
            'info@cptlbnews.press'), true));
// Length cap is measured on normalized text, so padding and verbosity fail.
check('67-char natural button label',
      cta('Please review and open your secure DocuSign document envelope today',
          'https://evil.com/', 'a@b.com'), true);
check('zero-width-space padded label',
      cta('View in DocuSign' + '​'.repeat(50), 'https://evil.com/', 'a@b.com'), true);
// The body is no longer truncated to 100KB before the scan.
const late = '<div>' + 'x'.repeat(120000) +
             '</div><a href="https://evil.com/">VIEW IN DOCUSIGN</a>';
check('CTA beyond 100KB', ctx.hasBrandMismatchedCta(late, 'a@b.com'), true);

console.log('\n=== Signal 7: HTML shapes that used to bypass the scanner ===');
// Each of these renders and navigates normally in a mail client, and each cost
// the attacker nothing. The tag scanner is now a quote-aware character walk
// rather than /<a\\s[^>]*>/, and accessible-name attributes are read
// alongside visible text.
check("title='>' swallowing the tag end",
      ctx.hasBrandMismatchedCta(
        '<a title=">" href="https://evil.com/">VIEW IN DOCUSIGN</a>', 'a@b.com'), true);
check('single-quoted attribute containing >',
      ctx.hasBrandMismatchedCta(
        "<a title='a>b' href='https://evil.com/'>VIEW IN DOCUSIGN</a>", 'a@b.com'), true);
check('HTML5 slash attribute separator (<a/href=...)',
      ctx.hasBrandMismatchedCta(
        '<a/href="https://evil.com/">VIEW IN DOCUSIGN</a>', 'a@b.com'), true);
// An image CTA is not an exotic evasion — it is what real phishing already
// uses, because it renders identically and has no text node to scan.
check('image-only CTA via img alt',
      ctx.hasBrandMismatchedCta(
        '<a href="https://evil.com/"><img alt="View in DocuSign" src="x.png"></a>',
        'a@b.com'), true);
check('image CTA via aria-label on the anchor',
      ctx.hasBrandMismatchedCta(
        '<a href="https://evil.com/" aria-label="Open in DocuSign"><img src="x.png"></a>',
        'a@b.com'), true);
check('image CTA via title on a nested element',
      ctx.hasBrandMismatchedCta(
        '<a href="https://evil.com/"><img title="Review in DocuSign" src="x.png"></a>',
        'a@b.com'), true);

console.log('\n=== Signal 7: abstains on legitimate mail ===');
check('<abbr> is not an anchor',
      ctx.hasBrandMismatchedCta(
        '<abbr href="https://evil.com/">VIEW IN DOCUSIGN</abbr>', 'a@b.com'), false);
check('genuine DocuSign image button',
      ctx.hasBrandMismatchedCta(
        '<a href="https://na3.docusign.net/Signing?a=1"><img alt="Review Document"></a>',
        'dse@docusign.net'), false);
check('brand in alt text with a genuine destination',
      ctx.hasBrandMismatchedCta(
        '<a href="https://docusign.com/"><img alt="View in DocuSign"></a>',
        'x@docusign.net'), false);
check('genuine docusign.net destination',
      cta('VIEW IN DOCUSIGN', 'https://eu.docusign.net/s?a=1', 'dse@docusign.net'), false);
check('third-party ESP click tracker',
      cta('View in DocuSign', 'https://u8.ct.sendgrid.net/ls/click?u=1', 'b@vendor.ca'), false);
check('sender-owned CNAMEd tracker',
      cta('View in DocuSign', 'https://click.acme.com/x', 'billing@acme.com'), false);
check('sender-aligned destination',
      cta('View in DocuSign', 'https://sign.acme.com/x', 'a@acme.com'), false);
check('brand named in prose, no CTA verb',
      cta('About DocuSign', 'https://evil.com/', 'a@b.com'), false);
check('long prose mentioning the brand',
      cta('This newsletter discusses how DocuSign and other electronic signature '
        + 'vendors approach compliance review across regulated industries today',
          'https://news.example.com/', 'e@news.com'), false);
check('mailto: destination abstains',
      cta('Sign in DocuSign', 'mailto:x@y.com', 'a@b.com'), false);
check('no brand in the anchor at all',
      cta('Click here now', 'https://evil.com/', 'a@b.com'), false);
// "Sign Now" normalizes to "signnow"; that key was removed for this reason.
check('"Sign Now" button (Ironclad)',
      cta('Sign Now', 'https://app.ironcladapp.com/x', 'noreply@ironclad.com'), false);
check('"Please review and sign now" (BambooHR)',
      cta('Please review and sign now', 'https://acme.bamboohr.com/f', 'hr@acme.com'), false);

console.log('\n=== Bounds: attacker-controlled input cannot hang the scan ===');
const patho = '<a href="https://evil.com/">DOCUSIGN'.repeat(900);
let t0 = Date.now();
const anchors = ctx.extractAnchors(patho);
const dt = Date.now() - t0;
check('900 unclosed anchors bounded to maxAnchorsScanned',
      anchors.length <= vm.runInContext('LIMITS.maxAnchorsScanned', ctx), true);
check('900 unclosed anchors complete under 250ms', dt < 250, true);
t0 = Date.now();
ctx.hasBrandMismatchedCta('x'.repeat(500000) +
  '<a href="https://evil.com/">View in DocuSign</a>', 'a@b.com');
check('500KB body completes under 250ms', (Date.now() - t0) < 250, true);

console.log('\n=== Bounds on the new tag scanner ===');
{
  let t0 = Date.now();
  ctx.extractAnchors('<a ' + 'z'.repeat(200000) + '>x</a>');
  check('200KB unterminated tag completes under 250ms', (Date.now() - t0) < 250, true);
  t0 = Date.now();
  ctx.extractAnchors('<a title="' + '>'.repeat(100000) + '" href="https://e.com/">x</a>');
  check('100k quoted > characters complete under 250ms', (Date.now() - t0) < 250, true);
}

console.log('\n=== Entity decoding ===');
check('no double-decoding of &amp;#47;', ctx.decodeHtmlEntities('&amp;#47;'), '&#47;');
check('out-of-range codepoint does not throw',
      ctx.decodeHtmlEntities('a&#1114112;b'), 'ab');
check('soft hyphen removed', ctx.decodeHtmlEntities('Docu&shy;Sign'), 'DocuSign');

console.log('\n=== Linear angle-bracket scanners (v6.74.0) ===');
{
  // The regexes these replaced, kept here as the specification. Each retried
  // from every '<' (or every character), so one From header or HTML body of
  // 100 KB stalled a run for 4-8 s.
  const spec = {
    extractEmailAddress: function(from) {
      if (!from) return '';
      // v6.104.0: a <...> that ENDS the header (trailing whitespace ignored) wins over the first one.
      const z = from.match(/<([^<>]+)>[ \t\r\n]*$/); if (z) return z[1].trim().toLowerCase();
      const a = from.match(/<([^>]+)>/); if (a) return a[1].trim().toLowerCase();
      const c = from.match(/([^\s<>()]+@[^\s<>()]+)/); if (c) return c[1].trim().toLowerCase();
      return from.trim().toLowerCase();
    },
    stripTrailingAngle: function(s) { return s.replace(/<[^>]*>$/, ''); },
    stripAngles: function(s) { return s.replace(/<[^>]*>/g, ''); },
    stripHtmlTags: function(s) { return s.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(); }
  };
  // Seeded, so a failure reproduces. Alphabet dense in the characters the
  // scanners branch on.
  let seed = 12345;
  const rand = function(n) { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const alpha = ['<', '>', '@', ' ', '(', ')', '"', '\t', 'a', 'B', '.', '\n', ' ', ' ', 'x@y'];
  const names = Object.keys(spec);
  const mismatches = {};
  names.forEach(function(n) { mismatches[n] = 0; });
  for (let it = 0; it < 50000; it++)
  {
    let s = '';
    const len = rand(24);
    for (let i = 0; i < len; i++) s += alpha[rand(alpha.length)];
    names.forEach(function(n) { if (ctx[n](s) !== spec[n](s)) mismatches[n]++; });
  }
  names.forEach(function(n) {
    check(n + ' matches the regex it replaced on 50,000 fuzzed inputs', mismatches[n], 0);
  });

  const N = 100000;
  const hostile = { "100 KB of '<'": '<'.repeat(N), '100 KB of letters': 'a'.repeat(N),
                    "'<' then 100 KB of letters": '<' + 'a'.repeat(N), "'<>' x 50,000": '<>'.repeat(N / 2) };
  names.forEach(function(n) {
    Object.keys(hostile).forEach(function(k) {
      const t0 = Date.now();
      ctx[n](hostile[k]);
      check(n + ' on ' + k + ' completes under 250ms', (Date.now() - t0) < 250, true);
    });
  });
}

console.log('\n' + '='.repeat(70));
console.log(failures === 0
  ? '✅ LINK-GRAPH TESTS PASSED (' + passed + ' assertions)'
  : '❌ LINK-GRAPH TESTS FAILED: ' + failures + ' of ' + (passed + failures));
process.exit(failures === 0 ? 0 : 1);

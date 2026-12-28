/**
 * Disposition tests — the only automated coverage of the code that
 * IRREVERSIBLY destroys mail.
 *
 * the .gs source is loaded into a `vm` context with GmailApp / Gmail /
 * PropertiesService / LockService / Utilities / Session stubbed, and every
 * side-effecting call is recorded. Assertions are made on that call log.
 *
 * This exists because two consecutive releases (v6.43.0, v6.44.0) were spent
 * fixing disposition bugs that no test could see: the Python harness cannot
 * exercise Apps Script runtime functions, so quarantine-vs-delete routing had
 * zero coverage. Both the 2026-09-16 incident (a quarantined message
 * permanently deleted) and the re-quarantine loop that followed it are
 * regression-tested below.
 *
 * Run: node tests/test_disposition.js
 */
'use strict';
const vm = require('vm');
const path = require('path');

// Every file in sources.json, concatenated as Apps Script concatenates them.
// Read once: this harness builds a fresh vm context per scenario and would
// otherwise re-read the whole source for each one.
const GS_SOURCE = require(path.join(__dirname, '..', 'scripts', 'sources.js')).concatSource();

let failures = 0;
let passed = 0;
function check(desc, cond, detail) {
  if (cond) { passed++; console.log('  ✅ ' + desc); }
  else { failures++; console.log('  ❌ ' + desc + (detail ? ' — ' + detail : '')); }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/**
 * Build a vm context with stubbed Apps Script services.
 * `opts.threads` is a list of fake threads returned by GmailApp.search().
 */
function makeCtx(opts) {
  opts = opts || {};
  const calls = [];
  const props = Object.assign({}, opts.props || {});

  const labelObj = name => ({ __label: name, getName: () => name });

  const ctx = {
    console,
    calls,
    props,
    Logger: { log() {} },
    Utilities: {
      sleep() {},
      formatDate: () => '2026/09/15',
      base64Encode: s => 'b64',
      // Required by archiveRawEml(). Without it the archive throws, reports
      // failure, and the archive invariant refuses every delete — which makes
      // unrelated tests fail for the right reason in a confusing way.
      newBlob: (content, type, name) => ({ content, type, name })
    },
    Session: { getScriptTimeZone: () => 'UTC' },
    LockService: {
      getScriptLock: () => ({ tryLock: () => true, releaseLock() {} })
    },
    PropertiesService: {
      getScriptProperties: () => ({
        getProperty: k => (k in props ? props[k] : null),
        setProperty: (k, v) => { props[k] = String(v); },
        deleteProperty: k => { delete props[k]; },
        getKeys: () => Object.keys(props)
      })
    },
    GmailApp: {
      search: (q) => {
        calls.push({ op: 'search', q });
        if (opts.searchResults && q in opts.searchResults) return opts.searchResults[q];
        return opts.threads || [];
      },
      getMessagesForThreads: ts => ts.map(t => t.__messages),
      getUserLabelByName: n => labelObj(n),
      createLabel: n => labelObj(n)
    },
    Gmail: {
      Users: {
        Labels: {
          list() { return { labels: [{ id: 'Label_PURGE', name: 'SpamDetectorPurge' },
                                     { id: 'Label_PHISH', name: 'Phishing' }] }; },
          create(body) { return { id: 'Label_NEW_' + body.name, name: body.name }; }
        },
        Messages: {
          modify(body, user, id) {
            calls.push({ op: 'modify', id,
                         add: body.addLabelIds || [], rm: body.removeLabelIds || [] });
          },
          batchDelete(body) { calls.push({ op: 'batchDelete', ids: body.ids.slice() }); },
          list(user, params) {
            calls.push({ op: 'list', labelIds: (params.labelIds || []).slice(),
                         q: params.q || null });
            // Honour the label intersection the caller asked for: only messages
            // the harness says carry every requested label come back.
            const want = params.labelIds || [];
            const folder = opts.spamFolder || {};
            const ids = Object.keys(folder).filter(id =>
              want.every(l => l === 'SPAM' || folder[id].indexOf(l) !== -1));
            return { messages: ids.map(id => ({ id })) };
          }
        }
      }
    },
    DriveApp: {
      getFolderById: () => ({
        createFile: () => ({ getUrl: () => 'https://drive/x', getId: () => 'f1' }),
        getFoldersByName: () => ({ hasNext: () => false }),
        getFilesByName: () => ({ hasNext: () => false }),
        getSharingAccess: () => 'PRIVATE',
        getEditors: () => [],
        getViewers: () => [],
        createFolder() { return this; }
      }),
      Access: { PRIVATE: 'PRIVATE', ANYONE_WITH_LINK: 'ANYONE_WITH_LINK' }
    }
  };
  vm.createContext(ctx);
  new vm.Script(GS_SOURCE).runInContext(ctx);
  return ctx;
}

/** A fake message whose HTML carries a brand-mismatched CTA (fires Rule 7). */
function phishMessage(id) {
  const html = '<p><a href="https://cptlbpolicy.com/">VIEW IN DOCUSIGN&#x2192;</a></p>';
  return {
    __id: id,
    getId: () => id,
    getSubject: () => 'Capital B | Bitcoin Policy Brief',
    getFrom: () => 'Capital B <info@cptlbnews.press>',
    getPlainBody: () => 'Capital B policy brief',
    getBody: () => html,
    getTo: () => '',
    getRawContent: () => 'X-SES-Outgoing: 1\r\nPrecedence: bulk\r\n\r\n' + html,
    getAttachments: () => [],
    getDate: () => new Date('2026-09-16T15:25:41Z'),
    // accumulateLogEntry() reads all three; omitting them made it throw, report
    // no archive, and the archive invariant then refused every delete.
    getThread: () => ({ getId: () => 't-' + id }),
    getReplyTo: () => '',
    getHeader: () => '',
    isUnread: () => true,
    isStarred: () => false
  };
}

/** A fake message that trips Rule 1 (blacklisted sender, here also bulk) and must be deleted. */
function blacklistMessage(id) {
  return {
    __id: id,
    getId: () => id,
    getSubject: () => 'Doctor: 92 million Americans on deadly drug',
    getFrom: () => 'FinRiseX <team@your.finrisex.com>',
    getPlainBody: () => 'body',
    getBody: () => '<p>body</p>',
    getTo: () => '',
    getRawContent: () => 'X-SES-Outgoing: 1\r\n\r\nbody',
    getAttachments: () => [],
    getDate: () => new Date('2026-09-16T15:25:41Z'),
    getThread: () => ({ getId: () => 't-' + id }),
    getReplyTo: () => '',
    getHeader: () => ''
  };
}

function fakeThread(messages, sink) {
  const labels = [];
  const ops = [];
  // `sink` is optionally makeCtx's `calls`, so label operations and Gmail API
  // operations land in ONE ordered log. Without it the invariant at
  // the .gs source "remove the label before deleting — a deleted thread
  // cannot be relabelled" is unprovable, because the two op kinds lived in
  // separate arrays and any findIndex comparison between them was meaningless.
  const record = o => { ops.push(o); if (sink) sink.push(o); };
  return {
    __messages: messages,
    __labels: labels,
    __ops: ops,
    getId: () => 't1',
    getFirstMessageSubject: () => messages[0].getSubject(),
    // threadHasLabel() reads this as a retry counter. Omitting it made the
    // helper fail closed (its deliberate behaviour) and every "first failure"
    // test silently exercised the second-failure path instead.
    getLabels: () => labels.map(n => ({ getName: () => n })),
    getMessages: () => messages,
    // Ops are recorded on the thread itself (__ops), not in makeCtx's `calls`,
    // which is out of scope here. removeLabel used to record nothing at all,
    // which made any assertion of the form
    //   findIndex(removeLabel) < findIndex(batchDelete)
    // pass vacuously at -1 < 0.
    addLabel(l) { record({ op: 'addLabel', label: l.__label }); labels.push(l.__label); },
    removeLabel(l) {
      record({ op: 'removeLabel', label: l.__label });
      const i = labels.indexOf(l.__label); if (i >= 0) labels.splice(i, 1);
    },
    moveToSpam() { labels.push('__MOVED_TO_SPAM__'); },
    moveToArchive() { labels.push('__ARCHIVED__'); }
  };
}

// ---------------------------------------------------------------------------
console.log('\n=== Rule 7 (brand-mismatched CTA) must quarantine, never destroy ===');
{
  const ctx = makeCtx();
  const msg = phishMessage('mPHISH');
  const thread = fakeThread([msg]);
  const destroyed = ctx.disposeDetectedMessage(msg, thread,
    ctx.collectSignals(msg), true);

  const deletes = ctx.calls.filter(c => c.op === 'batchDelete');
  const spamAdds = ctx.calls.filter(c => c.op === 'modify' && c.add.indexOf('SPAM') !== -1);
  const inboxRemovals = ctx.calls.filter(c => c.op === 'modify' && c.rm.indexOf('INBOX') !== -1);

  check('issues ZERO batchDelete calls', deletes.length === 0,
        JSON.stringify(deletes));
  check('never adds the SPAM label', spamAdds.length === 0,
        JSON.stringify(spamAdds));
  check('archives the message (removes INBOX)', inboxRemovals.length === 1);
  check('applies the Phishing label', thread.__labels.indexOf('Phishing') !== -1,
        JSON.stringify(thread.__labels));
  check('applies the SpamChecked label so it is not re-detected',
        thread.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(thread.__labels));
  check('reports the thread as NOT destroyed', destroyed === false);
}

console.log('\n=== Rules 1-6 must still permanently delete ===');
{
  const ctx = makeCtx();
  const msg = blacklistMessage('mSPAM');
  const thread = fakeThread([msg]);
  const signals = ctx.collectSignals(msg);
  const rule = ctx.getRuleFromSignals(signals).rule;
  // archived=true simulates archiveRawEml() having stored the raw message.
  const destroyed = ctx.disposeDetectedMessage(msg, thread, signals, true);

  const deletes = ctx.calls.filter(c => c.op === 'batchDelete');
  check('identified as a destructive rule (got ' + rule + ')',
        ['Rule 1','Rule 2','Rule 3','Rule 4','Rule 5','Rule 6'].indexOf(rule) !== -1);
  check('issues exactly one batchDelete', deletes.length === 1);
  check('deletes exactly one message id',
        deletes.length === 1 && deletes[0].ids.length === 1 && deletes[0].ids[0] === 'mSPAM');
  check('reports the thread as destroyed', destroyed === true);
}

console.log('\n=== Rule 1: a blacklisted sender convicts WITHOUT a bulk fingerprint (v6.108.0) ===');
{
  // Republic Signal (blacklisted v6.95.0) moved from Iterable/SES to HubSpot, which
  // is not in BULK_EMAIL_FINGERPRINTS. "Important: Mission X Alert" scored
  // blacklist=true, bulk=false and sat in the inbox, because Rule 1 required both.
  const ctx = makeCtx();
  const hubspot = Object.assign(blacklistMessage('mHUBSPOT'), {
    getSubject: () => 'Important: Mission X Alert',
    getFrom: () => '"Republic S." <the@liberty.republicsignal.com>',
    getRawContent: () => 'Return-Path: <x@bf10x.hubspotemail.net>\r\n' +
                         'From: "Republic S." <the@liberty.republicsignal.com>\r\n\r\nbody'
  });
  const sig = ctx.collectSignals(hubspot);
  check('the HubSpot-sent mill mail is NOT bulk (the precondition of the miss)',
        !!sig && sig.bulkEmailService === false && sig.blacklistedSender === true);
  check('...and is still Rule 1', ctx.makeVerdict(sig) === true &&
        ctx.getRuleFromSignals(sig).rule === 'Rule 1', ctx.getRuleFromSignals(sig).rule);
  const destroyed = ctx.disposeDetectedMessage(hubspot, fakeThread([hubspot]), sig, true);
  check('...and is PERMANENTLY deleted on the live path, after the archive',
        destroyed === true && ctx.calls.filter(c => c.op === 'batchDelete').length === 1);

  const bare = { clickbaitCount: 0, blacklistedSender: true, blacklistedSenderDomain: true };
  check('a full-domain blacklist match alone is Rule 1 (both decision functions agree)',
        ctx.makeVerdict(bare) === true && ctx.getRuleFromSignals(bare).rule === 'Rule 1');

  // Review of PR #37: a DOTLESS entry is a host substring, so 'investorplace' also
  // matches an unrelated investorplacement.co. Without bulk it must NOT convict.
  const sub = { clickbaitCount: 0, blacklistedSender: true };
  check('a dotless (substring) blacklist match alone is NOT a conviction',
        ctx.makeVerdict(sub) === false && ctx.getRuleFromSignals(sub).rule !== 'Rule 1',
        ctx.getRuleFromSignals(sub).rule);
  const placement = Object.assign(blacklistMessage('mPLACE'), {
    getFrom: () => 'Bob <bob@investorplacement.co>',
    getRawContent: () => 'From: Bob <bob@investorplacement.co>\r\n\r\nbody' });
  const ps = ctx.collectSignals(placement);
  check('bob@investorplacement.co (non-bulk) matches the dotless entry but is kept',
        !!ps && ps.blacklistedSender === true && ps.blacklistedSenderDomain === false &&
        ctx.getRuleFromSignals(ps).rule !== 'Rule 1', ps && ctx.getRuleFromSignals(ps).rule);
  const placementBulk = Object.assign(blacklistMessage('mPLACEB'), {
    getFrom: () => 'InvestorPlace <news@mail.investorplace.com>',
    getRawContent: () => 'X-SES-Outgoing: 1\r\nFrom: InvestorPlace <news@mail.investorplace.com>\r\n\r\nbody' });
  const pbs = ctx.collectSignals(placementBulk);
  check('...while a dotless match WITH bulk is still Rule 1 (unchanged)',
        !!pbs && ctx.getRuleFromSignals(pbs).rule === 'Rule 1', pbs && ctx.getRuleFromSignals(pbs).rule);
  check('the address must be the SENDER: a blacklisted host only in the display name does not convict',
        (function () {
          const m = Object.assign(blacklistMessage('mNAME'), {
            getFrom: () => '"the@republicsignal.com" <friend@example.org>',
            getRawContent: () => 'From: "the@republicsignal.com" <friend@example.org>\r\n\r\nbody' });
          const g = ctx.collectSignals(m);
          return !!g && g.blacklistedSender === false;
        })());
}

console.log('\n=== addToBlacklist / getBlacklist vet every user entry (v6.109.0) ===');
{
  // Since v6.108.0 a full-domain entry deletes non-bulk mail on its own (Rule 1), so one
  // mistaken entry would permanently delete every email from that domain.
  const WL = () => makeCtx().getWhitelist();
  const norm = (e, wl) => makeCtx().normalizeBlacklistEntry(e, wl || WL());
  const refused = (e, wl) => !!norm(e, wl).error;
  for (const bad of ['gmail.com', 'GMAIL.COM', ' gmail.com ', '.gmail.com', '@gmail.com', 'gmail.com.',
                     'gmail', 'mail.com', 'outlook.com', 'onmicrosoft.com', 'co.uk', 'com.au',
                     'googlegroups.com', 'substack.com', 'hubspotemail.net', 'cyberimpact.com',
                     'news', 'mail', 'invest', 'linkedin.com', 'e.linkedin.com', 'betakit.com',
                     'news.betakit.com', 'spam mill.com', 'a..b.com', 'x@', 'a@b@c.com', '',
                     '   ', null, 42, 'zendesk.com', 'docusign.net', 'zoom.us',
                     'blogspot.com', 'newsletter', 'notifications', 'ltd.uk', 'k12.ca.us']) {
    check('refused: ' + JSON.stringify(bad) + ' (' + (norm(bad).error || 'ACCEPTED') + ')', refused(bad));
  }
  const ok = (e, want) => { const r = norm(e); return !r.error && r.entry === want; };
  check('normalised: " Spammer.COM. " -> spammer.com', ok(' Spammer.COM. ', 'spammer.com'));
  check('normalised: ".newmill.example" -> newmill.example', ok('.newmill.example', 'newmill.example'));
  check('normalised: "@newmill.example" -> newmill.example', ok('@newmill.example', 'newmill.example'));
  check('normalised: zero-width space removed', ok('newmill.example​', 'newmill.example'));
  check('accepted: a long dotless entry (newsmillbrand)', ok('newsmillbrand', 'newsmillbrand'));
  // Review of PR #38: a TENANT of a shared platform matches only that tenant.
  check('accepted: a throwaway Microsoft tenant (scamco.onmicrosoft.com)',
        ok('scamco.onmicrosoft.com', 'scamco.onmicrosoft.com'));
  check('accepted: a Google Groups tenant host (millgroup.googlegroups.com)',
        ok('millgroup.googlegroups.com', 'millgroup.googlegroups.com'));
  check('accepted: one help-desk tenant (millco.zendesk.com), never the platform',
        ok('millco.zendesk.com', 'millco.zendesk.com'));
  check('accepted: an address fragment (customerservice@stan)', ok('customerservice@stan', 'customerservice@stan'));
  check('accepted: a specific free-mail ADDRESS is not the whole domain (bob.spam@gmail.com)',
        ok('bob.spam@gmail.com', 'bob.spam@gmail.com'));
  check('every SHIPPED blacklist entry passes the gate (a bad default would be dropped from storage)',
        vm.runInContext('DEFAULT_DOMAINS.suspicious', makeCtx()).every(d => !norm(d).error),
        vm.runInContext('DEFAULT_DOMAINS.suspicious', makeCtx()).filter(d => norm(d).error).join(','));

  // addToBlacklist refuses and stores nothing.
  const c = makeCtx();
  c.addToBlacklist('gmail.com');
  check('addToBlacklist("gmail.com") stores nothing', !('SUSPICIOUS_DOMAINS' in c.props));
  const g = c.collectSignals(Object.assign(blacklistMessage('mGM'), {
    getFrom: () => 'Pat <pat@gmail.com>', getRawContent: () => 'From: Pat <pat@gmail.com>\r\n\r\nhi' }));
  check('...and a friend on Gmail is not blacklisted', !!g && g.blacklistedSender === false);

  // addToBlacklist stores the NORMALISED form, which then matches.
  const c2 = makeCtx();
  c2.addToBlacklist('  .NewMill.Example. ');
  check('addToBlacklist stores the normalised entry',
        JSON.parse(c2.props.SUSPICIOUS_DOMAINS || '[]').indexOf('newmill.example') !== -1);
  const s2 = c2.collectSignals(Object.assign(blacklistMessage('mNM'), {
    getFrom: () => 'X <x@mail.newmill.example>', getRawContent: () => 'From: X <x@mail.newmill.example>\r\n\r\nb' }));
  check('...and convicts under Rule 1 (an uppercase/leading-dot entry used to match nothing)',
        !!s2 && c2.getRuleFromSignals(s2).rule === 'Rule 1', s2 && c2.getRuleFromSignals(s2).rule);

  // A hand-edited Script Property is vetted on READ: bad entries are dropped, good ones kept.
  const c3 = makeCtx({ props: { SUSPICIOUS_DOMAINS: JSON.stringify(['gmail.com', 'co.uk', 'news', 'Hand.Added.Example', 7]) } });
  const bl = c3.getBlacklist();
  check('getBlacklist drops a hand-edited gmail.com / co.uk / news / non-string entry',
        ['gmail.com', 'co.uk', 'news'].every(d => bl.indexOf(d) === -1) && bl.indexOf(7) === -1);
  check('...keeps a good hand-edited entry, normalised', bl.indexOf('hand.added.example') !== -1);
  check('...and keeps every shipped default', vm.runInContext('DEFAULT_DOMAINS.suspicious', c3).every(d => bl.indexOf(d) !== -1));
  const g3 = c3.collectSignals(Object.assign(blacklistMessage('mGM3'), {
    getFrom: () => 'Pat <pat@gmail.com>', getRawContent: () => 'From: Pat <pat@gmail.com>\r\n\r\nhi' }));
  check('...so a friend on Gmail is still not blacklisted', !!g3 && g3.blacklistedSender === false);

  // A user-WHITELISTED domain cannot be blacklisted over the top of it.
  const c4 = makeCtx({ props: { LEGITIMATE_DOMAINS: JSON.stringify(['mybank.example']) } });
  c4.addToBlacklist('alerts.mybank.example');
  check('a subdomain of a user-whitelisted domain is refused', !('SUSPICIOUS_DOMAINS' in c4.props));

  const c5 = makeCtx();
  c5.addToBlacklist('newmill.example');
  c5.removeFromBlacklist(' NewMill.Example ');
  check('removeFromBlacklist applies the same normalisation',
        JSON.parse(c5.props.SUSPICIOUS_DOMAINS).indexOf('newmill.example') === -1);
}

console.log('\n=== No Drive archive means NO permanent delete ===');
{
  // The invariant that did not exist before v6.47.0. Four comments in
  // the .gs source asserted "archived before deleting" while the Drive write
  // actually happened AFTER the batchDelete, so an interruption in between lost
  // the only copy. A destructive rule with no archive must now downgrade to a
  // hold, not delete.
  const ctx = makeCtx();
  const msg = blacklistMessage('mNOARCH');
  const thread = fakeThread([msg]);
  const signals = ctx.collectSignals(msg);
  check('rule is destructive (got ' + ctx.getRuleFromSignals(signals).rule + ')',
        ctx.getRuleFromSignals(signals).rule === 'Rule 1');

  const destroyed = ctx.disposeDetectedMessage(msg, thread, signals, false);
  check('unarchived destructive verdict issues NO batchDelete',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls));
  check('unarchived destructive verdict reports NOT destroyed', destroyed === false);
  check('thread is flagged SuspectedSpam for review',
        thread.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(thread.__labels));
  check('it is NOT mislabelled as Phishing (a spam rule fired, not Rule 7)',
        thread.__labels.indexOf('Phishing') === -1);

  // omitted argument must behave the same as false — fail safe on a bad call
  const ctx2 = makeCtx();
  const msg2 = blacklistMessage('mUNDEF');
  ctx2.disposeDetectedMessage(msg2, fakeThread([msg2]), ctx2.collectSignals(msg2));
  check('omitting the archived argument also refuses to delete',
        ctx2.calls.filter(c => c.op === 'batchDelete').length === 0);
}

console.log('\n=== Unidentified disposition must fail SAFE (quarantine, not delete) ===');
{
  const ctx = makeCtx();
  const msg = phishMessage('mNULL');
  const thread = fakeThread([msg]);
  const destroyed = ctx.disposeDetectedMessage(msg, thread, null); // rule = NONE
  check('null signals do not trigger batchDelete',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('null signals report NOT destroyed', destroyed === false);
}

console.log('\n=== Quarantine is terminal: repeated runs detect it exactly once ===');
{
  // A two-message thread: the phish plus a sibling that keeps INBOX, which is
  // the reply-chain lure shape. This is the M1 regression test.
  const phish = phishMessage('mPHISH');
  const sibling = blacklistMessage('mSIB');
  sibling.getFrom = () => 'Colleague <colleague@example.org>';
  sibling.getSubject = () => 'Re: quarterly numbers';
  sibling.getRawContent = () => 'Received: from mail.example.org\r\n\r\nhi';
  sibling.getBody = () => '<p>hi</p>';

  const thread = fakeThread([phish, sibling]);
  const ctx = makeCtx({ threads: [thread] });

  let detections = 0;
  const origDispose = ctx.disposeDetectedMessage;
  ctx.disposeDetectedMessage = function (m, t, s) { detections++; return origDispose(m, t, s); };

  // Simulate three consecutive 1-minute trigger cycles. GmailApp.search() is
  // stubbed to honour the -label: exclusions the real query carries.
  for (let run = 1; run <= 3; run++) {
    ctx.GmailApp.search = function () {
      const q = ctx.buildSearchQuery();
      const excluded = ['SpamChecked', 'Phishing'].some(function (name) {
        return q.indexOf('-label:' + name) !== -1 && thread.__labels.indexOf(name) !== -1;
      });
      return excluded ? [] : [thread];
    };
    ctx.processInbox();
  }

  check('detected exactly once across 3 runs (got ' + detections + ')', detections === 1);
  check('thread carries Phishing', thread.__labels.indexOf('Phishing') !== -1);
  check('thread carries SpamChecked', thread.__labels.indexOf('SpamChecked') !== -1);
  check('no batchDelete over 3 runs',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
}

console.log('\n=== markAsSpam tags its own verdicts before deleting ===');
{
  const ctx = makeCtx();
  const msg = blacklistMessage('mSPAM');
  ctx.markAsSpam(msg, fakeThread([msg]));
  const mod = ctx.calls.find(c => c.op === 'modify');
  check('purge label applied alongside SPAM',
        !!mod && mod.add.indexOf('Label_PURGE') !== -1 && mod.add.indexOf('SPAM') !== -1,
        JSON.stringify(mod));
  check('tag and spam-report happen in ONE modify call',
        ctx.calls.filter(c => c.op === 'modify').length === 1);
  check('tag is applied BEFORE the delete',
        ctx.calls.findIndex(c => c.op === 'modify') <
        ctx.calls.findIndex(c => c.op === 'batchDelete'));
}

console.log('\n=== Gmail spam phase 1: corroborated verdicts delete immediately ===');
{
  // The reported sender. No inbox rule fires on a direct-send free-mail
  // address and gmail.com cannot be blacklisted — but Gmail already flagged
  // it, and a machine-generated local part corroborates that. Deleted now, not
  // in seven days.
  const raju = blacklistMessage('mRAJU');
  raju.getFrom = () => 'raju <raju47326yu@gmail.com>';
  raju.getSubject = () => 'Hello friend';
  raju.getRawContent = () => 'Received: from mail-x\r\n\r\nhi';
  raju.getBody = () => '<p>hi</p>';
  const tRaju = fakeThread([raju]);

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  let queries = [];
  ctx.GmailApp.search = (q) => {
    queries.push(q);
    return q.indexOf('older_than') === -1 ? [tRaju] : [];
  };
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();

  const deleted = ctx.calls.filter(c => c.op === 'batchDelete')
                           .reduce((a, c) => a.concat(c.ids), []);
  check('raju47326yu@gmail.com is deleted immediately', deleted.indexOf('mRAJU') !== -1,
        'deleted=' + JSON.stringify(deleted));
  check('phase 1 query is NOT age-gated (corroboration acts now)',
        queries.some(q => q.indexOf('in:spam') !== -1 && q.indexOf('older_than') === -1),
        JSON.stringify(queries));
  check('phase 2 query IS age-gated',
        queries.some(q => q.indexOf('older_than:') !== -1), JSON.stringify(queries));
}

console.log('\n=== a version change re-reviews spam the OLD logic dismissed ===');
{
  // A message reviewed by an older version carries processedLabel and is
  // permanently invisible to any later improvement. That happened for real:
  // v6.50.1 began marking left-alone spam, so when v6.52.0 added Signal 8 to
  // catch throwaway free-mail senders, the messages it was written for had
  // already been marked and were skipped.
  const raju = blacklistMessage('mOLDMARK');
  raju.getFrom = () => 'raju <raju47326yu@gmail.com>';
  raju.getSubject = () => 'Hello friend';
  raju.getRawContent = () => 'Received: from mail-x\r\n\r\nhi';
  raju.getBody = () => '<p>hi</p>';
  const thread = fakeThread([raju]);
  thread.__labels.push('SpamChecked');      // reviewed by the old logic

  // Normal pass: the exclusion hides it.
  let ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  let q1 = null;
  ctx.GmailApp.search = (q) => { if (q.indexOf('in:spam') !== -1 && !q1) q1 = q;
    return (q.indexOf('-label:SpamChecked') !== -1) ? [] : [thread]; };
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam(false);
  check('normal pass excludes already-reviewed mail',
        !!q1 && q1.indexOf('-label:SpamChecked') !== -1, String(q1));

  // Forced pass: the exclusion is dropped and the message is finally judged.
  ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  let q2 = null;
  ctx.GmailApp.search = (q) => { if (q.indexOf('in:spam') !== -1 && !q2) q2 = q;
    return q.indexOf('older_than') === -1 ? [thread] : []; };
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam(true);
  check('forced pass drops the already-reviewed exclusion',
        !!q2 && q2.indexOf('-label:SpamChecked') === -1, String(q2));
  check('forced pass still excludes our own verdicts',
        !!q2 && q2.indexOf('-label:SpamDetectorPurge') !== -1, String(q2));
  check('previously-dismissed spam is now deleted',
        ctx.calls.filter(c => c.op === 'batchDelete')
                 .reduce((a,c)=>a.concat(c.ids),[]).indexOf('mOLDMARK') !== -1,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));

  // A whitelisted sender must survive the forced pass too.
  const wl = blacklistMessage('mOLDWL');
  wl.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  wl.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  wl.getBody = () => '<p>hi</p>';
  const tWl = fakeThread([wl]);
  tWl.__labels.push('SpamChecked');
  ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [tWl] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam(true);
  check('whitelisted mail survives a forced full re-review',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
}

console.log('\n=== a real person on free mail is NOT deleted by corroboration ===');
{
  // The whole risk of Signal 8 is deleting mail from a person. These must fall
  // through to the grace period, not to immediate deletion.
  for (const [id, from, desc] of [
    ['mJANE', 'Jane Doe <jane.doe@gmail.com>',   'ordinary name'],
    ['mJOHN', 'John <john1985@gmail.com>',       'name + birth year'],
    ['mMIKE', 'Mike <mike_92@yahoo.com>',        'name + short digits'],
    ['mKENT', 'Clark <clark.kent1938@gmail.com>', 'dotted name + year']
  ]) {
    const m = blacklistMessage(id);
    m.getFrom = () => from;
    m.getSubject = () => 'Following up on our chat';
    m.getRawContent = () => 'Received: from mail-x\r\n\r\nhi';
    m.getBody = () => '<p>hi</p>';
    const thread = fakeThread([m]);
    const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [thread] : []);
    ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
    ctx.reviewGmailSpam();

    check('NOT deleted on corroboration: ' + desc,
          ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
          JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
    check('marked reviewed so it is judged once: ' + desc,
          thread.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(thread.__labels));
  }
}

console.log('\n=== phase 2: aged mail deletes on Gmail\'s word, whitelist spared ===');
{
  const aged = blacklistMessage('mAGED');
  aged.getFrom = () => 'Someone <hello@unknown-sender.com>';
  aged.getRawContent = () => 'Received: from mail-x\r\n\r\nhi';
  aged.getBody = () => '<p>hi</p>';
  const wl = blacklistMessage('mWLAGED');
  wl.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  wl.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  wl.getBody = () => '<p>hi</p>';

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') !== -1
    ? [fakeThread([aged]), fakeThread([wl])] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();

  const deleted = ctx.calls.filter(c => c.op === 'batchDelete')
                           .reduce((a, c) => a.concat(c.ids), []);
  check('aged uncorroborated mail IS deleted', deleted.indexOf('mAGED') !== -1,
        'deleted=' + JSON.stringify(deleted));
  check('aged WHITELISTED mail is NOT deleted', deleted.indexOf('mWLAGED') === -1,
        'deleted=' + JSON.stringify(deleted));
  check('grace period comes from CONFIG and is a positive integer',
        Number.isInteger(vm.runInContext('CONFIG.gmailSpamGraceDays', ctx)) &&
        vm.runInContext('CONFIG.gmailSpamGraceDays', ctx) > 0);
}

console.log('\n=== Apple relay whitelist entry: a transport, not a sender (v6.124.0) ===');
{
  const MODESENS = 'ModeSens <modesens_at_mail_modesens_com_aaaa1111_bbbb2222@privaterelay.appleid.com>';
  const OTHERSHOP = 'Other Shop <news_at_mail_othershop_example_aaaa1111_bbbb2222@privaterelay.appleid.com>';
  const mail = (id, from) => {
    const m = blacklistMessage(id);
    m.getFrom = () => from;
    m.getSubject = () => 'Come back';
    m.getRawContent = () => 'Received: from mail-x\r\n\r\nhi';
    m.getPlainBody = () => 'hi';
    m.getBody = () => '<p>hi</p>';
    return m;
  };
  const review = (from, aged, extraWhitelist, labels, subject) => {
    const m = mail('mREL', from), thread = fakeThread([m]);
    if (subject) m.getSubject = () => subject;
    const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    ctx.Gmail.Users.Messages.get = () => {
      if (labels === 'throw') throw new Error('api down');
      return { labelIds: labels || ['SPAM'] };
    };
    if (extraWhitelist) {
      const base = ctx.getWhitelist();
      ctx.getWhitelist = () => base.concat(extraWhitelist);
    }
    ctx.GmailApp.search = q => ((q.indexOf('older_than') !== -1) === aged ? [thread] : []);
    ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
    ctx.reviewGmailSpam(true);
    return ctx.calls.filter(c => c.op === 'batchDelete').length > 0;
  };
  check('Spam: blacklisted store behind the relay is deleted at once', review(MODESENS, false) === true);
  check('Spam: other relay mail waits out the grace period', review(OTHERSHOP, false) === false);
  check('Spam: other relay mail is deleted once aged', review(OTHERSHOP, true) === true);
  const one = 'news_at_mail_othershop_example_aaaa1111_bbbb2222@privaterelay.appleid.com';
  check('Spam: a whitelisted single relay address is never deleted',
        review(OTHERSHOP, true, [one]) === false && review(OTHERSHOP, false, [one]) === false);

  check('Spam: ...also when it was typed with capitals and a trailing space',
        review(OTHERSHOP, true, [one.replace('news', 'News') + ' ']) === false);
  check('Spam review: an INBOX message in a spam thread is never deleted',
        review(OTHERSHOP, true, null, ['INBOX']) === false && review(OTHERSHOP, false, null, ['INBOX']) === false);
  check('Spam review: an unreadable label keeps the message', review(OTHERSHOP, true, null, 'throw') === false);
  const DROPBOX = OTHERSHOP.replace('Other Shop', 'Dropbox').replace('mail_othershop_example', 'dropbox_com');
  const SHARE = 'Alice shared a folder with you';
  check('Spam: a real share notice through the relay waits out the grace period',
        review(DROPBOX, false, null, null, SHARE) === false);
  check('Spam: ...while the same notice from an unrelated host is still deleted at once',
        review('Dropbox <x@unrelated-host.example>', false, null, null, SHARE) === true);

  const ctx = makeCtx();
  check('inbox: other relay mail is still whitelisted', ctx.collectSignals(mail('mI1', OTHERSHOP)) === null &&
        ctx.isWhitelistedSender(mail('mI2', OTHERSHOP)) === true);
  const s = ctx.collectSignals(mail('mI3', MODESENS));
  check('inbox: blacklisted store behind the relay convicts under Rule 1',
        s !== null && ctx.makeVerdict(s) === true && ctx.getRuleFromSignals(s).rule === 'Rule 1',
        JSON.stringify(s && ctx.getRuleFromSignals(s)));
  check('inbox: an undecodable relay address stays whitelisted',
        ctx.collectSignals(mail('mI4', 'X <abc@privaterelay.appleid.com>')) === null);
  check('Spam: an ordinary whitelisted sender stays whitelisted',
        ctx.collectSignals(mail('mI5', 'LinkedIn <a@linkedin.com>'), true) === null);
}

console.log('\n=== the whitelist holds across all header forms ===');
{
  for (const [id, from, desc] of [
    ['mWL1', 'LinkedIn <jobalerts-noreply@linkedin.com>',     'angle form'],
    ['mWL2', 'notifications@linkedin.com (LinkedIn)',         'RFC2822 comment form'],
    ['mWL3', '"' + 'A'.repeat(600) + '" <news@substack.com>', '600-char display name'],
    ['mWL4', 'news@substack.com',                             'bare address']
  ]) {
    const m = blacklistMessage(id);
    m.getFrom = () => from;
    m.getRawContent = () => 'Received: from mail.example\r\n\r\nhi';
    m.getBody = () => '<p>hi</p>';
    const thread = fakeThread([m]);
    const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    ctx.GmailApp.search = () => [thread];   // both phases see it
    ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
    ctx.reviewGmailSpam();
    check('whitelisted NEVER deleted, either phase: ' + desc,
          ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
          JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
  }
}

console.log('\n=== every non-deleting branch marks the thread reviewed ===');
{
  // (a) archive unavailable
  const na = blacklistMessage('mMARK2');
  na.getFrom = () => 'raju <raju47326yu@gmail.com>';
  na.getRawContent = () => 'Received: from x\r\n\r\nhi';
  na.getBody = () => '<p>hi</p>';
  const tNa = fakeThread([na]);
  let ctx = makeCtx();   // no folder id
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [tNa] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();
  check('unarchivable is NOT deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('unarchivable is still marked reviewed',
        tNa.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(tNa.__labels));

  // (b) collectSignals throws
  const boom = blacklistMessage('mMARK3');
  boom.getRawContent = () => { throw new Error('malformed MIME'); };
  const tBoom = fakeThread([boom]);
  ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [tBoom] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();
  check('a throwing message is NOT deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('a throwing message is still marked reviewed',
        tBoom.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(tBoom.__labels));

  // (c) Advanced Service missing -> fallback must not count as deleted
  const fb = blacklistMessage('mMARK4');
  fb.getFrom = () => 'raju <raju47326yu@gmail.com>';
  fb.getRawContent = () => 'Received: from x\r\n\r\nhi';
  fb.getBody = () => '<p>hi</p>';
  const tFb = fakeThread([fb]);
  ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [tFb] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.Gmail = undefined;
  ctx.reviewGmailSpam();
  check('no Advanced Service means no delete, no crash',
        !ctx.calls.some(c => c.op === 'batchDelete'));
  check('undeletable message is marked reviewed',
        tFb.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(tFb.__labels));
}

console.log('\n=== uncorroborated Spam-folder mail is copied to Drive, readably ===');
{
  // The Gmail connector refuses SPAM even by thread id, so this copy is the
  // only way to read a zero-signal miss (the MyChart Medicare-kit scam).
  // Returns a DriveApp stub recording every file operation, plus the set of
  // filenames that already exist.
  function recordingDrive(existing, created, sharing) {
    const folder = {
      getFoldersByName: n => ({ hasNext: () => false }),
      createFolder(n) { created.push({ op: 'createFolder', name: n }); return folder; },
      getFilesByName: n => ({ hasNext: () => existing.indexOf(n) !== -1 }),
      getSharingAccess: () => sharing || 'PRIVATE',
      getEditors: () => [], getViewers: () => [],
      createFile(blob) { created.push({ op: 'createFile', name: blob.name,
                                        content: blob.content, type: blob.type });
                         return { getUrl: () => 'https://drive/x' }; }
    };
    return { getFolderById: () => folder,
             Access: { PRIVATE: 'PRIVATE' } };
  }
  function scamMessage(id, from) {
    const m = blacklistMessage(id);
    m.getFrom = () => from;
    // Neutral on purpose: this block tests the COPY, so the message must
    // score zero and land in AWAITING_GRACE. (A MyChart-scam fixture stopped
    // doing that the moment v6.66.0 learned to catch it.)
    m.getSubject = () => 'Following up on our chat';
    m.__raw = 'Received: from x\r\nSubject: kit\r\n\r\nclaim now';
    m.__rawReads = 0;
    m.getRawContent = () => { m.__rawReads++; return m.__raw; };
    m.getBody = () => '<p>hi</p>';
    return m;
  }
  function run(msg, drive, forced) {
    const thread = fakeThread([msg]);
    const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    ctx.DriveApp = drive;
    ctx.__logged = [];
    ctx.Logger = { log: m => ctx.__logged.push(String(m)) };
    ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [thread] : []);
    ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
    ctx.reviewGmailSpam(!!forced);
    return { ctx, thread };
  }

  // (a) the copy is written, under the MessageId the Sheet row carries
  let created = [];
  const scam = scamMessage('mMEDKIT', 'Someone <hello@unknown-sender.com>');
  let r = run(scam, recordingDrive([], created));
  const files = created.filter(c => c.op === 'createFile');
  check('uncorroborated spam is copied to Drive exactly once', files.length === 1,
        JSON.stringify(created));
  check('copy is named <messageId>.eml, matching the Sheet\'s MessageId column',
        files.length === 1 && files[0].name === 'mMEDKIT.eml', JSON.stringify(files));
  check('copy holds the full raw RFC 822 message',
        files.length === 1 && files[0].content === scam.__raw &&
        files[0].type === 'message/rfc822', JSON.stringify(files));
  check('copy lands in the "Spam Folder" subfolder',
        created.some(c => c.op === 'createFolder' && c.name === 'Spam Folder'),
        JSON.stringify(created));
  check('copying does not delete it (still awaiting grace)',
        r.ctx.calls.filter(c => c.op === 'batchDelete').length === 0);

  // (b) the forced re-review on a version change must not re-read or duplicate
  created = [];
  const again = scamMessage('mMEDKIT', 'Someone <hello@unknown-sender.com>');
  r = run(again, recordingDrive(['mMEDKIT.eml'], created), true);
  check('an already-copied message is not copied again',
        created.filter(c => c.op === 'createFile').length === 0, JSON.stringify(created));
  check('an already-copied message costs no extra getRawContent()',
        again.__rawReads === 1, 'reads=' + again.__rawReads + ' (collectSignals reads once)');

  // (c) whitelisted mail is legitimate — it never goes to Drive
  created = [];
  const wl = scamMessage('mWLCOPY', 'LinkedIn <jobalerts-noreply@linkedin.com>');
  run(wl, recordingDrive([], created));
  check('whitelisted Spam-folder mail is NOT copied',
        created.filter(c => c.op === 'createFile').length === 0, JSON.stringify(created));

  // (d) a broken Drive must not change what happens to the message
  const broken = scamMessage('mDRIVEDOWN', 'Someone <hello@unknown-sender.com>');
  r = run(broken, { getFolderById: () => { throw new Error('Drive down'); } });
  check('a Drive failure deletes nothing',
        r.ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('a Drive failure still marks the thread reviewed',
        r.thread.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(r.thread.__labels));
  // The per-thread catch would ALSO mark it reviewed and delete nothing, so the
  // two checks above cannot tell a contained failure from an escaped one. This
  // can: an escaped throw skips the tally and misreports the run.
  check('a Drive failure is contained: the message is still tallied as awaiting grace',
        r.ctx.__logged.some(l => l.indexOf('1 awaiting grace period') !== -1),
        JSON.stringify(r.ctx.__logged));
}

console.log('\n=== Spam-folder copies: one folder lookup per run, and they expire ===');
{
  // (e) two messages, one subfolder resolution
  let lookups = 0;
  const folder = {
    getFoldersByName: () => { lookups++; return { hasNext: () => false }; },
    createFolder() { return folder; },
    getFilesByName: () => ({ hasNext: () => false }),
    getSharingAccess: () => 'PRIVATE', getEditors: () => [], getViewers: () => [],
    createFile: () => ({})
  };
  const msgs = ['mC1', 'mC2'].map(id => {
    const m = blacklistMessage(id);
    m.getFrom = () => 'Someone <hello@unknown-sender.com>';
    m.getSubject = () => 'Following up';
    m.getRawContent = () => 'Received: from x\r\n\r\nhi';
    m.getBody = () => '<p>hi</p>';
    return fakeThread([m]);
  });
  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.DriveApp = { getFolderById: () => folder, Access: { PRIVATE: 'PRIVATE' } };
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? msgs : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();
  check('the copy subfolder is resolved once per run, not once per message',
        lookups === 1, 'lookups=' + lookups);

  // (e2) a shared folder gets NO copies — some of this mail is legitimate
  let createdShared = 0;
  const shared = Object.assign({}, folder, {
    getSharingAccess: () => 'ANYONE_WITH_LINK',
    createFile: () => { createdShared++; return {}; } });
  shared.createFolder = () => shared;
  const ctxS = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctxS.DriveApp = { getFolderById: () => shared, Access: { PRIVATE: 'PRIVATE' } };
  ctxS.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? msgs : []);
  ctxS.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctxS.reviewGmailSpam();
  check('nothing is copied into a link-shared folder', createdShared === 0,
        'created=' + createdShared);

  // (f) the sweep trashes expired copies and keeps fresh ones
  const DAY = 24 * 60 * 60 * 1000;
  const grace = vm.runInContext('CONFIG.gmailSpamGraceDays', ctx);
  const mk = (name, ageDays) => ({ name, trashed: false, getName: () => name,
    getDateCreated: () => new Date(Date.now() - ageDays * DAY),
    setTrashed(v) { this.trashed = v; } });
  const old   = mk('1a0c1d658eef5562.eml', grace + 8);
  const fresh = mk('1a0d835568e9ef25.eml', grace + 6);
  const users = mk('my notes.eml',         grace + 30);   // not ours
  const list = [old, fresh, users];
  const sub = { getFiles: () => { let i = 0;
    return { hasNext: () => i < list.length, next: () => list[i++] }; } };
  ctx.DriveApp = { getFolderById: () => ({
    getFoldersByName: n => { let done = n !== 'Spam Folder';
      return { hasNext: () => !done, next: () => { done = true; return sub; } }; } }) };
  sub.isTrashed = () => false;
  ctx.sweepSpamFolderCopies();
  check('a copy older than grace+7 days is trashed', old.trashed === true);
  check('a copy younger than grace+7 days is kept', fresh.trashed === false);
  check('a file that is not one of our <messageId>.eml copies is never trashed',
        users.trashed === false);

  // (g) a broken Drive must not throw out of maintenance
  ctx.DriveApp = { getFolderById: () => { throw new Error('Drive down'); } };
  let threw = false;
  try { ctx.sweepSpamFolderCopies(); } catch (e) { threw = true; }
  check('sweepSpamFolderCopies never throws', !threw);
}

console.log('\n=== logging: every reviewed message produces a row ===');
{
  const raju = blacklistMessage('mLOG1');
  raju.getFrom = () => 'raju <raju47326yu@gmail.com>';
  raju.getRawContent = () => 'Received: from x\r\n\r\nhi';
  raju.getBody = () => '<p>hi</p>';
  const linked = blacklistMessage('mLOG2');
  linked.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  linked.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  linked.getBody = () => '<p>hi</p>';

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1
    ? [fakeThread([raju]), fakeThread([linked])] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);

  const rows = [];
  const orig = ctx.accumulateLogEntry;
  ctx.accumulateLogEntry = function (m, sig, type, opts) {
    rows.push({ id: m.getId(), type, skipArchive: !!(opts && opts.skipArchive) });
    return orig(m, sig, type, opts);
  };
  ctx.reviewGmailSpam();

  // Only the DELETED message is logged. A whitelisted keep is a non-action,
  // and a row for it reads in the Sheet as "LinkedIn was flagged as spam".
  // It also grew without bound: whitelisted mail is never deleted, so it sits
  // in the folder permanently and the v6.54.0 forced re-review re-judged it on
  // every version change — a fresh pair of rows per deploy.
  check('only the deleted message is logged', rows.length === 1,
        JSON.stringify(rows));
  const del  = rows.find(r => r.id === 'mLOG1');
  const kept = rows.find(r => r.id === 'mLOG2');
  check('corroborated deletion logs CORROBORATED or CONFIRMED',
        !!del && (del.type === 'GMAIL_SPAM_CORROBORATED' ||
                  del.type === 'GMAIL_SPAM_CONFIRMED'), JSON.stringify(del));
  check('deleted message IS archived to Drive',
        !!del && del.skipArchive === false);
  check('whitelisted keep writes NO Sheet row', kept === undefined,
        JSON.stringify(rows));
  check('whitelisted keep is still not deleted',
        ctx.calls.filter(c => c.op === 'batchDelete')
                 .reduce((a, c) => a.concat(c.ids), []).indexOf('mLOG2') === -1,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
  check('FREEMAIL_RANDOM_LOCAL appears in the signals CSV',
        vm.runInContext("buildSignalsCsv({freeMailRandomLocal:true})", ctx)
          .indexOf('FREEMAIL_RANDOM_LOCAL') !== -1);
}

console.log('\n=== a message that cannot be evaluated is not exempted ===');
{
  // The bug: getRawContent() throwing made analyzeMessage() return
  // {isSpam:false}, indistinguishable from a genuine clean verdict, and
  // processInbox() then stamped SpamChecked — which removes the thread from the
  // search query for good. Malformed MIME was a PERMANENT detector exemption
  // an attacker could trigger on purpose.
  const throwingMessage = (id) => {
    const m = blacklistMessage(id);
    m.getRawContent = () => { throw new Error('malformed MIME'); };
    return m;
  };

  // 1. The verdict must report that no judgement was reached.
  {
    const c = makeCtx({});
    const v = c.analyzeMessage(throwingMessage('mTHREW1'));
    check('a throwing message is not judged spam', v.isSpam === false);
    check('and is reported as unevaluated', v.unevaluated === 'error',
          JSON.stringify(v.unevaluated));
  }

  // 2. First failure: flagged for review, but NOT marked processed — so the
  //    next run tries again instead of exempting it forever.
  {
    const c = makeCtx({});
    const m = throwingMessage('mTHREW2');
    const t = fakeThread([m], c.calls);
    // Scoped to the inbox query: an unscoped stub also feeds this thread to
    // reviewGmailSpam() and the recheck pass, which then apply SpamChecked and
    // make the assertion below pass or fail for the wrong reason.
    c.GmailApp.search = (q) => (q.indexOf('in:inbox') !== -1 ? [t] : []);
    c.GmailApp.getMessagesForThreads = () => [[m]];
    c.processInbox();
    check('first failure applies the review label',
          t.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(t.__labels));
    check('first failure does NOT apply SpamChecked (so it is retried)',
          t.__labels.indexOf('SpamChecked') === -1, JSON.stringify(t.__labels));
    check('and nothing was deleted',
          c.calls.filter(x => x.op === 'batchDelete').length === 0);
  }

  // 3. Second failure: the retry is spent, so it IS marked processed. Otherwise
  //    genuinely undecodable mail becomes an unbounded re-fetch loop — the
  //    failure mode that cost 11,500 reads/day in v6.50.1.
  {
    const c = makeCtx({});
    const m = throwingMessage('mTHREW3');
    const t = fakeThread([m], c.calls);
    t.__labels.push('SuspectedSpam');          // already tried once
    // Scoped to the inbox query: an unscoped stub also feeds this thread to
    // reviewGmailSpam() and the recheck pass, which then apply SpamChecked and
    // make the assertion below pass or fail for the wrong reason.
    c.GmailApp.search = (q) => (q.indexOf('in:inbox') !== -1 ? [t] : []);
    c.GmailApp.getMessagesForThreads = () => [[m]];
    c.processInbox();
    check('second failure DOES apply SpamChecked (retry bounded)',
          t.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(t.__labels));
  }

  // 4. An oversize message is permanently unevaluable, so retrying it forever
  //    buys nothing — it must be marked processed on the FIRST pass.
  {
    const c = makeCtx({});
    const m = blacklistMessage('mBIG');
    m.getBody = () => 'x'.repeat(6 * 1024 * 1024);   // over the 5MB cap
    const t = fakeThread([m], c.calls);
    // Scoped to the inbox query: an unscoped stub also feeds this thread to
    // reviewGmailSpam() and the recheck pass, which then apply SpamChecked and
    // make the assertion below pass or fail for the wrong reason.
    c.GmailApp.search = (q) => (q.indexOf('in:inbox') !== -1 ? [t] : []);
    c.GmailApp.getMessagesForThreads = () => [[m]];
    c.processInbox();
    check('oversize mail is flagged for review',
          t.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(t.__labels));
    check('oversize mail IS marked processed (permanently unevaluable)',
          t.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(t.__labels));
  }

  // 5. One signal throwing must not discard the others: a blacklisted bulk
  //    sender is still caught even when an unrelated signal fails.
  {
    const c = makeCtx({});
    const m = blacklistMessage('mPARTIAL');
    // Signal 5 is `subject.trim() === '' && getAttachments()...`, so it
    // short-circuits on a non-empty subject and never touches attachments.
    // An empty subject is what actually reaches the throwing call.
    m.getSubject = () => '';
    m.getAttachments = () => { throw new Error('attachment read failed'); };
    const sig = c.collectSignals(m);
    check('an unrelated signal failure does not discard the rest',
          !!sig && sig.blacklistedSender === true && sig.bulkEmailService === true,
          JSON.stringify(sig));
    check('the gap is recorded as degraded', !!sig && sig._degraded === true);
    check('spam is still convicted despite the gap', c.makeVerdict(sig) === true);
    check('DEGRADED is surfaced in the Sheet signals column',
          c.buildSignalsCsv(sig).indexOf('DEGRADED') !== -1,
          c.buildSignalsCsv(sig));
  }

  // 6. A degraded run that finds NOTHING is not a clean bill of health.
  {
    const c = makeCtx({});
    const m = blacklistMessage('mCLEANISH');
    m.getSubject = () => '';                 // reaches Signal 5, see above
    m.getFrom = () => 'Ada <ada@example.org>';
    m.getRawContent = () => 'Received: from mail.example.org\r\n\r\nhi';
    m.getBody = () => '<p>hi</p>';
    m.getPlainBody = () => 'hi';
    m.getAttachments = () => { throw new Error('attachment read failed'); };
    const v = c.analyzeMessage(m);
    check('degraded + not-spam is reported as unevaluated',
          v.isSpam === false && v.unevaluated === 'error',
          JSON.stringify({ isSpam: v.isSpam, unevaluated: v.unevaluated }));
  }

  // 7. threadHasLabel must fail CLOSED — a false would grant another retry
  //    every run if label reads are broken.
  {
    const c = makeCtx({});
    const t = fakeThread([blacklistMessage('mLBL')], c.calls);
    t.getLabels = () => { throw new Error('labels unavailable'); };
    check('threadHasLabel fails closed when labels cannot be read',
          c.threadHasLabel(t, 'SuspectedSpam') === true);
  }
}

console.log('\n=== auditRunIntegrity: prod tells on itself ===');
{
  // Every disposition bug this project shipped was invisible in production:
  // the code believed it had acted and nothing disagreed out loud. These
  // assertions cover the two invariants that would have caught them.
  const audited = (build) => {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const rows = [];
    const errs = [];
    c.queueAuditRow = (t, d) => rows.push({ type: t, detail: d });
    c.flushSpamLog = () => {};
    c.logError = e => errs.push(String(e));
    build(c);
    c.auditRunIntegrity();
    return { rows, errs };
  };

  // 1. A delete with no Sheet row must be reported. Deletion is irreversible,
  //    so an unlogged delete destroys the only record that it happened.
  {
    const { rows, errs } = audited(c => {
      const m = blacklistMessage('mGAP');
      c.deleteMessagePermanently(m, fakeThread([m], c.calls));
    });
    check('an unlogged permanent delete raises AUDIT_LOG_GAP',
          rows.some(r => r.type === 'AUDIT_LOG_GAP'), JSON.stringify(rows));
    check('the log gap names the message id',
          rows.some(r => r.detail.indexOf('mGAP') !== -1), JSON.stringify(rows));
    check('the log gap also reaches logError',
          errs.some(e => e.indexOf('AUDIT FAILED') !== -1), JSON.stringify(errs));
  }

  // 2. The normal path — logged, then deleted — must stay silent. An audit that
  //    cries wolf on healthy runs is one the user learns to ignore.
  {
    const { rows } = audited(c => {
      const m = blacklistMessage('mOK');
      c.accumulateLogEntry(m, c.collectSignals(m), 'GMAIL_SPAM_CONFIRMED');
      c.deleteMessagePermanently(m, fakeThread([m], c.calls));
    });
    check('a logged-then-deleted message raises nothing',
          rows.length === 0, JSON.stringify(rows));
  }

  // 3. A completely idle run raises nothing.
  check('an idle run raises nothing', audited(() => {}).rows.length === 0);

  // 4. Aged spam that phase 2 could not remove must be reported. This is the
  //    "is prod acting on the Spam folder at all?" invariant — the one whose
  //    violation sat unnoticed through two releases.
  {
    const { rows, errs } = audited(c => {
      const m = blacklistMessage('mAGED');
      const t = fakeThread([m], c.calls);
      c.GmailApp.search = (q) => (q.indexOf('older_than') !== -1 ? [t] : []);
      c.GmailApp.getMessagesForThreads = ts => ts.map(x => x.__messages);
      // The delete fails, so phase 2 neither removed nor spared it.
      c.Gmail.Users.Messages.batchDelete = () => { throw new Error('quota'); };
      c.reviewGmailSpam(false);
    });
    check('aged spam left behind raises AUDIT_SPAM_NOT_ACTIONED',
          rows.some(r => r.type === 'AUDIT_SPAM_NOT_ACTIONED'), JSON.stringify(rows));
    check('the not-actioned finding reaches logError',
          errs.some(e => e.indexOf('SPAM NOT ACTIONED') !== -1), JSON.stringify(errs));
  }

  // 5. A whitelisted sender phase 2 spares is NOT a failure to action.
  {
    const { rows } = audited(c => {
      const m = blacklistMessage('mWLAGED');
      m.getFrom = () => 'LinkedIn <invitations@linkedin.com>';
      const t = fakeThread([m], c.calls);
      c.GmailApp.search = (q) => (q.indexOf('older_than') !== -1 ? [t] : []);
      c.GmailApp.getMessagesForThreads = ts => ts.map(x => x.__messages);
      c.reviewGmailSpam(false);
    });
    check('deliberately spared whitelisted mail raises nothing',
          rows.length === 0, JSON.stringify(rows));
  }

  // 6. The audit must never break the run it audits.
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    c.queueAuditRow = () => { throw new Error('sheet down'); };
    const m = blacklistMessage('mTHROW');
    c.deleteMessagePermanently(m, fakeThread([m], c.calls));
    let threw = false;
    try { c.auditRunIntegrity(); } catch (e) { threw = true; }
    check('a failing audit does not throw into the run', threw === false);
  }
}

console.log('\n=== heartbeat + errors are reachable from outside Apps Script ===');
{
  // Logger.log writes ONLY to the Apps Script execution transcript, which no
  // API this project holds credentials for can read (script.processes is not a
  // granted scope, and Cloud Logging received nothing). So "did the last run
  // succeed?" was unanswerable without opening the editor by hand, and a clean
  // run looked identical to a script that crashed on its first line.
  const c = makeCtx({});
  const out = { log: [], error: [] };
  c.console = { log: m => out.log.push(String(m)), error: m => out.error.push(String(m)) };

  c.logError('boom');
  check('logError reaches console.error (Cloud Logging)',
        out.error.some(e => e.indexOf('boom') !== -1), JSON.stringify(out.error));

  c.logRunHeartbeat({ processed: 3, spam: 1, errors: 0, auditFindings: 0 });
  const hb = out.log.find(l => l.indexOf('RUN v') === 0);
  check('a heartbeat line is emitted per run', !!hb, JSON.stringify(out.log));
  // SCRIPT_VERSION is a top-level `const`, so it lives in the vm's lexical
  // scope and is NOT a property of the context object — read it by evaluation.
  const ver = vm.runInContext('SCRIPT_VERSION', c);
  check('the heartbeat carries the running version',
        !!hb && !!ver && hb.indexOf('v' + ver) !== -1, String(hb) + ' ver=' + ver);
  check('a healthy run reports audit=clean',
        !!hb && hb.indexOf('audit=clean') !== -1, String(hb));

  out.log.length = 0;
  c.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 2 });
  check('audit findings are visible in the heartbeat',
        out.log.some(l => l.indexOf('audit=FINDINGS:2') !== -1), JSON.stringify(out.log));

  // The Health tab is the readable surface. console.* is not: Apps Script
  // routes it to Cloud Logging under the script's attached GCP project, and
  // this script uses the auto-created default one, which no credential here can
  // query. Verified empirically — the project in .clasp.json has never received
  // a log entry.
  {
    const writes = [];
    const hc = makeCtx({ props: { SPAM_LOG_SHEET_ID: 'sheet1' } });
    let health = null;
    hc.SpreadsheetApp = {
      openById: () => ({
        getSheetByName: n => (n === 'Health' ? health : null),
        insertSheet: n => {
          health = {
            getRange: (r, c, nr, nc) => ({
              setValues: v => writes.push({ r, rows: v.length, v: v }) }),
            setFrozenRows() {}
          };
          return health;
        }
      })
    };
    hc.logRunHeartbeat({ processed: 2, spam: 1, errors: 0, auditFindings: 0 });
    // One write covering rows 1-2: header + gauge together, so an existing tab
    // cannot keep a stale schema. v6.58.0 created a 7-column header and v6.58.1
    // wrote 8 values, leaving LastError unlabelled in column H.
    const w = writes.find(x => x.r === 1);
    check('header and gauge are written together', !!w && w.rows === 2,
          JSON.stringify(writes));
    check('the header names all 8 columns',
          !!w && w.v[0].length === 8 && w.v[0][0] === 'LastRunAt' &&
          w.v[0][7] === 'LastError', JSON.stringify(w && w.v[0]));
    const row = w && { v: w.v[1] };
    check('a healthy run reports status OK', !!row && row.v[2] === 'OK', JSON.stringify(row));
    check('health carries the counters', !!row && row.v[3] === 2 && row.v[4] === 1,
          JSON.stringify(row));
    check('the gauge row is 8 wide, matching the header',
          !!row && row.v.length === 8, JSON.stringify(row));

    // Eventful runs always write; quiet runs are throttled so the 1-minute
    // trigger does not pay a Sheets call every minute.
    const before = writes.length;
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0 });
    check('a quiet run immediately after is throttled', writes.length === before,
          'writes=' + writes.length);

    // ...but a VERSION CHANGE must bypass it, or a post-deploy check sees the
    // OLD version for up to 5 minutes and fails on staleness rather than on a
    // defect. A flaky check is one that gets ignored.
    hc.props.LAST_HEALTH_VERSION = '0.0.1';
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0 });
    check('a version change bypasses the throttle', writes.length > before,
          'writes=' + writes.length);
    check('the new version is recorded so it fires only once',
          hc.props.LAST_HEALTH_VERSION === vm.runInContext('SCRIPT_VERSION', hc),
          String(hc.props.LAST_HEALTH_VERSION));
    const after = writes.length;
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0 });
    check('the next quiet run is throttled again', writes.length === after,
          'writes=' + writes.length);
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 3 });
    const flagged = writes[writes.length - 1];
    check('audit findings bypass the throttle and report AUDIT_FINDINGS',
          !!flagged && flagged.v[1][2] === 'AUDIT_FINDINGS', JSON.stringify(flagged));
  }

  // A run that THROWS must still report. Placed in the try (v6.58.0) the
  // heartbeat only fired on success, so a failed run was indistinguishable
  // from a trigger that never fired — the very blind spot it exists to close.
  {
    const writes = [];
    const hc = makeCtx({ props: { SPAM_LOG_SHEET_ID: 'sheet1' } });
    let health = null;
    hc.SpreadsheetApp = { openById: () => ({
      getSheetByName: n => (n === 'Health' ? health : null),
      insertSheet: () => (health = {
        getRange: (r, c, nr, nc) => ({
          setValues: v => writes.push({ r, rows: v.length, v: v }) }),
        setFrozenRows() {} }) }) };
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0,
                         runError: 'TypeError: boom' });
    const row = writes.length ? { v: writes[writes.length - 1].v[1] } : null;
    check('a thrown run reports status THREW', !!row && row.v[2] === 'THREW',
          JSON.stringify(row));
    check('the error text is recorded on the health row',
          !!row && String(row.v[7]).indexOf('boom') !== -1, JSON.stringify(row));
    check('THREW outranks a clean counter set',
          !!row && row.v[2] !== 'OK', JSON.stringify(row));

    // ...and must not be swallowed by the quiet-run throttle.
    const before = writes.length;
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0,
                         runError: 'TypeError: again' });
    check('a thrown run bypasses the throttle', writes.length > before,
          'writes=' + writes.length);
  }

  // The Drive marker is the machine-readable surface: its NAME carries status,
  // and Drive metadata is readable with exactly the credentials `clasp login`
  // already produces — unlike the transcript (needs script.processes), Cloud
  // Logging (needs a manually attached GCP project) or the Health tab itself
  // (Sheets API is not enabled for clasp's OAuth client).
  {
    const drive = { created: [], renamed: [], props: { SPAM_LOG_FOLDER_ID: 'folder123' } };
    const hc = makeCtx({ props: drive.props });
    let health = null;
    hc.SpreadsheetApp = { openById: () => ({
      getSheetByName: n => (n === 'Health' ? health : null),
      insertSheet: () => (health = {
        getRange: () => ({ setValues() {} }), setFrozenRows() {} }) }) };
    hc.DriveApp = {
      getFolderById: () => ({ createFile: (n) => { drive.created.push(n);
        return { getId: () => 'marker1' }; } }),
      getFileById: (id) => ({ setName: n => drive.renamed.push({ id, n }) })
    };

    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0 });
    check('a health marker file is created on first run', drive.created.length === 1,
          JSON.stringify(drive.created));
    check('the marker name carries status and version',
          /^SpamDetector_health_OK_v[\d.]+_/.test(drive.created[0] || ''),
          String(drive.created[0]));
    // hc.props, not drive.props — makeCtx copies the props object it is given.
    check('the marker id is remembered', hc.props.HEALTH_MARKER_FILE_ID === 'marker1',
          JSON.stringify(hc.props));

    // Subsequent runs RENAME the same file — never accumulate copies.
    hc.logRunHeartbeat({ processed: 1, spam: 0, errors: 0, auditFindings: 0 });
    check('later runs rename rather than create', drive.created.length === 1 &&
          drive.renamed.length === 1, JSON.stringify(drive));
    check('the rename targets the remembered id',
          (drive.renamed[0] || {}).id === 'marker1', JSON.stringify(drive.renamed));

    // A failing run must be visible in the name, since that is the whole point.
    hc.logRunHeartbeat({ processed: 0, spam: 0, errors: 0, auditFindings: 0,
                         runError: 'TypeError: boom' });
    const last = drive.renamed[drive.renamed.length - 1];
    check('a thrown run is visible in the marker name',
          !!last && last.n.indexOf('_health_THREW_') !== -1, JSON.stringify(last));

    // A deleted marker must be recreated, not silently skipped forever.
    hc.DriveApp.getFileById = () => { throw new Error('gone'); };
    hc.logRunHeartbeat({ processed: 2, spam: 0, errors: 0, auditFindings: 0 });
    check('a deleted marker is recreated', drive.created.length === 2,
          JSON.stringify(drive.created));
  }

  // A broken Drive must not break the run.
  {
    const hc = makeCtx({ props: { SPAM_LOG_SHEET_ID: 'sheet1',
                                  SPAM_LOG_FOLDER_ID: 'folder123' } });
    let health = null;
    hc.SpreadsheetApp = { openById: () => ({
      getSheetByName: n => (n === 'Health' ? health : null),
      insertSheet: () => (health = {
        getRange: () => ({ setValues() {} }), setFrozenRows() {} }) }) };
    hc.DriveApp = { getFolderById: () => { throw new Error('drive down'); },
                    getFileById: () => { throw new Error('drive down'); } };
    let threw = false;
    try { hc.logRunHeartbeat({ processed: 1, spam: 0, errors: 0, auditFindings: 0 }); }
    catch (e) { threw = true; }
    check('an unwritable Drive marker does not break the run', threw === false);
  }

  // A broken Sheet must not break the run either.
  {
    const hc = makeCtx({ props: { SPAM_LOG_SHEET_ID: 'sheet1' } });
    hc.SpreadsheetApp = { openById: () => { throw new Error('sheet down'); } };
    let threw = false;
    try { hc.logRunHeartbeat({ processed: 1, spam: 0, errors: 0, auditFindings: 0 }); }
    catch (e) { threw = true; }
    check('an unwritable Health tab does not break the run', threw === false);
  }

  // Logging must never be able to break the run.
  const c2 = makeCtx({});
  c2.console = { log() { throw new Error('no console'); },
                 error() { throw new Error('no console'); } };
  let threw = false;
  try { c2.logError('x'); c2.logRunHeartbeat({ processed:0, spam:0, errors:0, auditFindings:0 }); }
  catch (e) { threw = true; }
  check('a broken console does not break the run', threw === false);
}

console.log('\n=== null signals are a deliberate disposition, not a miss ===');
{
  // The Sheet's rule-description column is derived from getRuleFromSignals().
  // For null signals it used to read "False negative — no rule triggered",
  // which asserted the detector had FAILED on mail it had judged correctly on
  // purpose. Every live caller passing null is deliberate: GMAIL_SPAM_EXPIRED
  // and SPAM_MISSED_REFUSED_WHITELISTED. A real false negative is re-scored
  // before logging, so it carries signals and never lands here.
  const c = makeCtx({});
  const d = c.getRuleFromSignals(null).description;
  check('null signals report rule NONE', c.getRuleFromSignals(null).rule === 'NONE');
  check('null signals are NOT described as a false negative',
        d.toLowerCase().indexOf('false negative') === -1, d);
}

console.log('\n=== Signal 9: callback phishing (the raju47326yu Norton scam) ===');
{
  // Verbatim shape of the message that got past every other signal on
  // 2026-09-17. It has NO links (so Signal 7 has nothing to compare), is
  // direct-send (so Rules 1-3 have no bulk prerequisite) and its subject is a
  // flat statement (so no clickbait or fear pattern fires). The payload is a
  // phone number, which is exactly why an email filter cannot follow it.
  const NORTON_BODY = [
    'Invoice Date: Thursday, September 17, 2026',
    'Invoice No: 73125625',
    'Payment ID: 384S14L31CNIVUQ31',
    '',
    'Hey Geoff C Freedman,',
    'This is an advance notification regarding your upcoming membership',
    'renewal with Norton.',
    'your subscription is scheduled to renew automatically on Thursday,',
    'September 17, 2026 using the payment method associated with your account.',
    'Product: Norton Antivirus Security',
    'Renewal Amount: $145.91',
    'If you have any questions regarding your membership or would like to',
    'update your account, please contact our support team at +1 (859) 433-9193.',
    '(c) 2026 Norton. All rights reserved.'
  ].join('\n');

  function callbackMessage(id) {
    const m = blacklistMessage(id || 'mCB');
    // From display name is the RECIPIENT'S OWN NAME — self-spoof.
    m.getFrom = () => 'Geoff C Freedman <raju47326yu@gmail.com>';
    m.getSubject = () => 'It has been updated to Invoice 73125625.';
    m.getPlainBody = () => NORTON_BODY;
    m.getBody = () => '<pre>' + NORTON_BODY + '</pre>';
    // No bulk fingerprint: sent straight through smtp.gmail.com.
    m.getRawContent = () => 'Received: from [172.28.1.128]\r\n' +
                            'from: Geoff C Freedman <raju47326yu@gmail.com>\r\n\r\n' +
                            NORTON_BODY;
    return m;
  }

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  const sig = ctx.collectSignals(callbackMessage('mCB1'));

  check('Signal 9 fires on the real callback scam',
        !!sig && sig.callbackPhishing === true, JSON.stringify(sig));
  check('it is judged spam', ctx.makeVerdict(sig) === true);
  check('it is attributed to Rule 9',
        ctx.getRuleFromSignals(sig).rule === 'Rule 9',
        ctx.getRuleFromSignals(sig).rule);
  check('CALLBACK_PHISHING appears in the signals CSV',
        ctx.buildSignalsCsv(sig).indexOf('CALLBACK_PHISHING') !== -1,
        ctx.buildSignalsCsv(sig));
  check('it corroborates a Gmail spam verdict',
        ctx.hasCorroboratingSignal(sig) === true);
  // The signals it does NOT have are the point — this is why it was missed.
  check('no other rule could have caught it',
        sig.clickbaitCount === 0 && !sig.fearMongering &&
        !sig.brandMismatchedCta && !sig.bulkEmailService,
        'clickbait=' + sig.clickbaitCount + ' fear=' + sig.fearMongering +
        ' cta=' + sig.brandMismatchedCta + ' bulk=' + sig.bulkEmailService);

  // Disposition: QUARANTINED, never deleted. Rule 9 is absent from
  // DESTRUCTIVE_RULES, and the residual FP class (a person forwarding a real
  // receipt with a callback number) must stay recoverable.
  {
    const c2 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const msg = callbackMessage('mCB2');
    const th  = fakeThread([msg], c2.calls);
    const destroyed = c2.disposeDetectedMessage(msg, th, c2.collectSignals(msg), true);
    check('Rule 9 does NOT permanently delete',
          c2.calls.filter(x => x.op === 'batchDelete').length === 0,
          JSON.stringify(c2.calls.filter(x => x.op === 'batchDelete')));
    check('Rule 9 reports the thread as surviving', destroyed === false);
    check('Rule 9 applies the Phishing label',
          th.__labels.indexOf('Phishing') !== -1, JSON.stringify(th.__labels));
    // Not `typeof getRuleFromSignals === 'function'` — that passes whatever
    // the disposition does. Rule 9 must reach the quarantine branch as an
    // EXPECTED rule, so no "Unidentified rule" error may be raised.
    const errs = [];
    const c3 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    c3.logError = e => errs.push(String(e));
    const m3 = callbackMessage('mCB3');
    const t3 = fakeThread([m3], c3.calls);
    c3.disposeDetectedMessage(m3, t3, c3.collectSignals(m3), true);
    check('Rule 9 is not reported as an unidentified verdict',
          errs.every(e => e.indexOf('Unidentified rule') === -1),
          JSON.stringify(errs));
  }

  // False-positive guards. Each removes exactly ONE of the four conditions,
  // so each proves that condition is load-bearing rather than decorative.
  const drop = (mut) => {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = callbackMessage('mFP');
    mut(m);
    const g = c.collectSignals(m);
    return !!g && g.callbackPhishing === true;
  };

  check('NOT free mail (billing from a real corporate domain) -> no fire',
        drop(m => { m.getFrom = () => 'Norton <billing@norton.com>'; }) === false);
  check('no impersonated brand (a real personal invoice) -> no fire',
        drop(m => {
          const b = NORTON_BODY.replace(/Norton/g, 'my consulting work');
          m.getPlainBody = () => b; m.getBody = () => '<pre>' + b + '</pre>';
        }) === false);
  check('no phone number (nothing to call) -> no fire',
        drop(m => {
          const b = NORTON_BODY.replace('+1 (859) 433-9193', 'our help centre');
          m.getPlainBody = () => b; m.getBody = () => '<pre>' + b + '</pre>';
        }) === false);
  check('no billing language (a plain note) -> no fire',
        drop(m => {
          const b = 'Hi, Norton asked me to pass on their number: +1 (859) 433-9193.';
          m.getPlainBody = () => b; m.getBody = () => '<pre>' + b + '</pre>';
        }) === false);
  check('a friend on gmail sharing a phone number -> no fire',
        drop(m => {
          m.getSubject = () => 'my new number';
          const b = 'Hey, my new number is 604 555 0134 — call any time.';
          m.getPlainBody = () => b; m.getBody = () => '<pre>' + b + '</pre>';
        }) === false);
}

console.log('\n=== Signal 10: free-mail sender using the recipient\'s own name ===');
{
  // The 2026-09-30 miss: the Norton campaign again, with the brand swapped for
  // "Google Workspace" — which IMPERSONATED_SUPPORT_BRANDS did not name, so it
  // scored zero on everything. The self-spoofed display name did not rotate.
  const WS_BODY = [
    'Order No: #54123650',
    'Google Workspace Plan Confirmation',
    'Hey Geoff C Freedman,',
    'Amount: $293.00',
    'Payment Method: Bank Card',
    'Customer Support Contact Details',
    '+1 (582) 245-0306'
  ].join('\n');

  // `brand` lets a test swap in a name the brand list does not hold, so the
  // self-name path is proven on its own rather than riding on the list.
  function selfNamedMessage(id, opts) {
    const o = Object.assign({
      from: 'Geoff C Freedman <allbashashaik170@gmail.com>',
      to:   'Geoff C Freedman <geoff.c.freedman@gmail.com>',
      brand: 'Zorblax Cloud',
      extra: ''               // further raw header lines, e.g. 'Cc: ...\r\n'
    }, opts || {});
    const body = WS_BODY.replace(/Google Workspace/g, o.brand);
    const m = blacklistMessage(id);
    m.getFrom = () => o.from;
    m.getTo = () => (o.to === null ? '' : o.to);
    m.getSubject = () => 'Thank You for Your purchase #54123650';
    m.getPlainBody = () => body;
    m.getBody = () => '<pre>' + body + '</pre>';
    m.getRawContent = () => 'Received: from [10.200.0.178]\r\n' +
      'From: ' + o.from + '\r\n' +
      (o.to === null ? '' : 'To: ' + o.to + '\r\n') + o.extra + '\r\n' + body;
    return m;
  }
  const sigOf = (opts) => {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    return c.collectSignals(selfNamedMessage('mSN', opts));
  };

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  const sig = sigOf();
  check('Signal 10 fires: your name, a stranger\'s gmail address',
        !!sig && sig.selfNamedSender === true, JSON.stringify(sig));
  check('it fills Signal 9\'s brand slot for a brand NOT on the list',
        sig.callbackPhishing === true, JSON.stringify(sig));
  check('which reaches Rule 9 (quarantine, never delete)',
        ctx.getRuleFromSignals(sig).rule === 'Rule 9',
        ctx.getRuleFromSignals(sig).rule);
  check('the real "Google Workspace" brand fires Signal 9 via the list too',
        sigOf({ brand: 'Google Workspace',
                from: 'Someone Else <allbashashaik170@gmail.com>' })
          .callbackPhishing === true);

  // Alone it convicts nothing in the inbox, but corroborates in Spam.
  const alone = { clickbaitCount: 0, selfNamedSender: true };
  check('selfNamedSender alone is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false &&
        ctx.getRuleFromSignals(alone).rule === 'NONE');
  check('selfNamedSender alone corroborates a Gmail spam verdict',
        ctx.hasCorroboratingSignal(alone) === true);
  check('SELF_NAMED_SENDER appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('SELF_NAMED_SENDER') !== -1);

  // Each guard removes one innocent reading; each must hold on its own.
  const fires = (opts) => sigOf(opts).selfNamedSender === true;
  check('mailing yourself (sender address in To:) -> no fire',
        fires({ from: 'Geoff C Freedman <geoff.c.freedman@gmail.com>' }) === false);
  check('reply-all that includes the sender in To: -> no fire',
        fires({ to: 'Geoff C Freedman <geoff.c.freedman@gmail.com>, ' +
                    'Ann <allbashashaik170@gmail.com>' }) === false);
  check('a service copying you your own action (not free mail) -> no fire',
        fires({ from: 'Geoff C Freedman <noreply@forms.example.com>' }) === false);
  check('a one-word name ("Geoff" from another Geoff) -> no fire',
        fires({ from: 'Geoff <allbashashaik170@gmail.com>',
                to:   'Geoff <geoff.c.freedman@gmail.com>' }) === false);
  check('a different name -> no fire',
        fires({ from: 'Ann Smith <allbashashaik170@gmail.com>' }) === false);
  check('To: has no display name -> no fire',
        fires({ to: 'geoff.c.freedman@gmail.com' }) === false);
  check('no To: header at all -> no fire',
        fires({ to: null }) === false);
  check('quotes, case and spacing do not defeat it',
        fires({ from: '"geoff  c FREEDMAN" <allbashashaik170@gmail.com>' }) === true);
  check('reordered with punctuation ("Freedman, Geoff C.") still fires',
        fires({ from: '"Freedman, Geoff C." <allbashashaik170@gmail.com>' }) === true);
  check('a zero-width space inside the name does not defeat it',
        fires({ from: 'Geo\u200Bff C Freedman <allbashashaik170@gmail.com>' }) === true);
  check('neither header has a name (\'\' === \'\') -> no fire',
        fires({ from: 'allbashashaik170@gmail.com',
                to:   'geoff.c.freedman@gmail.com' }) === false);
  check('punctuation-only name (". .") -> no fire',
        fires({ from: '". ." <allbashashaik170@gmail.com>',
                to:   '". ." <geoff.c.freedman@gmail.com>' }) === false);

  // Mailing yourself, as Gmail sees "yourself". Both v6.68.0 reviews found
  // the first draft compared raw text, so each of these fired.
  const ME = 'Geoff C Freedman <geoff.c.freedman@gmail.com>';
  check('yourself -> your own +tag address -> no fire',
        fires({ from: ME, to: 'Geoff C Freedman <geoff.c.freedman+receipts@gmail.com>' }) === false);
  check('yourself -> your own address without dots -> no fire',
        fires({ from: ME, to: 'Geoff C Freedman <geoffcfreedman@gmail.com>' }) === false);
  check('yourself from @googlemail.com -> no fire',
        fires({ from: 'Geoff C Freedman <geoff.c.freedman@googlemail.com>' }) === false);
  check('mixed-case To address of yourself -> no fire',
        fires({ from: ME, to: 'Geoff C Freedman <Geoff.C.Freedman@Gmail.com>' }) === false);
  // Sender's local part deliberately shares no word with the name, so the
  // Delivered-To exclusion is the ONLY guard standing between it and a fire.
  check('sender is the receiving account (Delivered-To) -> no fire',
        fires({ from: 'Geoff C Freedman <g.c.f.77@gmail.com>',
                to: 'Geoff C Freedman <list-copy@example.com>',
                extra: 'Delivered-To: gcf77+inbox@gmail.com\r\n' }) === false);
  check('sender is in Cc -> no fire',
        fires({ extra: 'Cc: allbashashaik170@gmail.com\r\n' }) === false);
  check('a scam Delivered-To you still fires (it is not the sender)',
        fires({ extra: 'Delivered-To: geoff.c.freedman@gmail.com\r\n' }) === true);
  check('your own second free-mail account (name in address) -> no fire',
        fires({ from: 'Geoff C Freedman <geoff@icloud.com>' }) === false);
  check('...nor freedman.g@yahoo.com',
        fires({ from: 'Geoff C Freedman <freedman.g@yahoo.com>' }) === false);
}

console.log('\n=== v6.69.0: the gaps v6.68.0 named (loose name, encoding, phones, domains) ===');
{
  // Reuses the Signal 10 message shape. Brand 'Zorblax Cloud' is NOT on the
  // list, so Signal 9 can only fire through the recipient's-name slot.
  const BODY = (phone) => ['Order No: #54123650', 'Zorblax Cloud Plan Confirmation',
                           'Amount: $293.00', 'Payment Method: Bank Card',
                           'Customer Support ' + phone].join('\n');
  function msg(o) {
    o = Object.assign({ from: 'Geoff C Freedman <allbashashaik170@gmail.com>',
                        to: 'Geoff C Freedman <geoff.c.freedman@gmail.com>',
                        extra: 'Delivered-To: geoff.c.freedman@gmail.com\r\n',
                        phone: '+1 (582) 245-0306', rawFrom: null, rawTo: null }, o);
    const m = blacklistMessage('mGAP');
    const body = BODY(o.phone);
    m.getFrom = () => o.from;
    m.getTo = () => o.to;
    m.getSubject = () => 'Thank You for Your purchase #54123650';
    m.getPlainBody = () => body;
    m.getBody = () => '<pre>' + body + '</pre>';
    m.getRawContent = () => 'Received: from [10.200.0.178]\r\n' +
      'From: ' + (o.rawFrom || o.from) + '\r\n' +
      (o.to ? 'To: ' + (o.rawTo || o.to) + '\r\n' : '') + o.extra + '\r\n' + body;
    return m;
  }
  const sig = (o) => makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } })
                       .collectSignals(msg(o || {}));

  // ── Loose name match: Signal 9 only, never the STRONG corroborator ──
  const bcc = sig({ to: 'undisclosed-recipients:;' });
  check('Bcc / undisclosed To: name matches the Delivered-To local part -> callback',
        bcc.callbackPhishing === true, JSON.stringify(bcc));
  check('...but that loose match is NOT selfNamedSender (no Spam-folder deletion)',
        bcc.selfNamedSender === false);
  check('bare To address -> callback via its local part',
        sig({ to: 'geoff.c.freedman@gmail.com' }).callbackPhishing === true);
  const dropped = sig({ from: 'Geoff Freedman <allbashashaik170@gmail.com>' });
  check('middle initial dropped ("Geoff Freedman") -> callback, loose only',
        dropped.callbackPhishing === true && dropped.selfNamedSender === false,
        JSON.stringify(dropped));
  check('a stranger\'s name, bare To -> no callback',
        sig({ from: 'Ann Smith <allbashashaik170@gmail.com>',
              to: 'undisclosed-recipients:;' }).callbackPhishing === false);
  check('one shared word is not enough ("Geoff Smith") -> no callback',
        sig({ from: 'Geoff Smith <allbashashaik170@gmail.com>' }).callbackPhishing === false);
  check('loose match still honours "not yourself" (your +tag alias, bare To)',
        sig({ from: 'Geoff Freedman <gcf77@gmail.com>', to: 'gcf77+r@gmail.com',
              extra: 'Delivered-To: gcf77+r@gmail.com\r\n' }).callbackPhishing === false);
  check('loose match still honours "name in sender address" (geoff@icloud.com)',
        sig({ from: 'Geoff Freedman <geoff@icloud.com>',
              to: 'undisclosed-recipients:;' }).callbackPhishing === false);
  check('Signal 9 still needs a phone number on the loose path',
        sig({ to: 'undisclosed-recipients:;', phone: 'via our help centre' })
          .callbackPhishing === false);

  // ── Encoded names: decoded getFrom/getTo are read, not the raw header ──
  const enc = sig({ rawFrom: '=?utf-8?B?R2VvZmYgQyBGcmVlZG1hbg==?= <allbashashaik170@gmail.com>' });
  check('RFC 2047-encoded From name in the raw header still matches',
        enc.selfNamedSender === true, JSON.stringify(enc));
  const encTo = sig({ rawTo: '=?utf-8?B?R2VvZmYgQyBGcmVlZG1hbg==?= <geoff.c.freedman@gmail.com>' });
  check('RFC 2047-encoded To name in the raw header still matches',
        encTo.selfNamedSender === true, JSON.stringify(encTo));

  // ── Phone disguises ──
  check('"1-8OO-555-0134" (letter O for zero) -> callback',
        sig({ phone: '1-8OO-555-0134' }).callbackPhishing === true);
  check('full-width digits "+１ (５８２) ２４５-０３０６" -> callback',
        sig({ phone: '+１ (５８２) ２４５-０３０６' }).callbackPhishing === true);
  check('spaced toll-free "1 8 0 0 5 5 5 0 1 3 4" -> callback',
        sig({ phone: '1 8 0 0 5 5 5 0 1 3 4' }).callbackPhishing === true);
  check('spaced NON-toll-free digits are not taken as a phone number',
        sig({ phone: '6 0 4 5 5 5 0 1 3 4' }).callbackPhishing === false);

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  check('deobfuscatePhoneText leaves ordinary words alone',
        ctx.deobfuscatePhoneText('call us about your 200 orders today') ===
        'call us about your 200 orders today',
        ctx.deobfuscatePhoneText('call us about your 200 orders today'));
  check('deobfuscatePhoneText: "8oo" -> "800", "1 8 0 0" -> "1800"',
        ctx.deobfuscatePhoneText('1-8oo-555 and 1 8 0 0') === '1-800-555 and 1800',
        ctx.deobfuscatePhoneText('1-8oo-555 and 1 8 0 0'));

  // ── Domains ──
  const ms = sig({ from: 'Norton Billing <x7k2qa9@billingdesk42.onmicrosoft.com>',
                   to: 'undisclosed-recipients:;' });
  check('a *.onmicrosoft.com tenant is a callback sender for Signal 9',
        sig({ from: 'Geoff C Freedman <x7k2qa9@billingdesk42.onmicrosoft.com>' })
          .callbackPhishing === true);
  check('...but NOT for Signal 8 (machine-looking tenant names are normal)',
        ms.freeMailRandomLocal === false, JSON.stringify(ms));
  check('a regional free-mail sender (yahoo.ca) now counts',
        sig({ from: 'Geoff C Freedman <allbashashaik170@yahoo.ca>' })
          .selfNamedSender === true);
  check('a corporate sender with your name and a bare To -> no callback',
        sig({ from: 'Geoff Freedman <billing@zorblax.example>',
              to: 'undisclosed-recipients:;' }).callbackPhishing === false);

  // ── A loose-only callback quarantines but does NOT skip the grace period ──
  // The draft said so in a comment while callbackPhishing (STRONG) carried the
  // loose match straight into hasCorroboratingSignal(). Pin it.
  check('loose-only callback is marked _callbackLooseOnly',
        bcc._callbackLooseOnly === true, JSON.stringify(bcc));
  check('...and does NOT corroborate a Gmail spam verdict',
        ctx.hasCorroboratingSignal(bcc) === false);
  check('...while still reaching Rule 9 (inbox quarantine)',
        ctx.getRuleFromSignals(bcc).rule === 'Rule 9');
  check('...and is visible in the log as CALLBACK_NAME_ONLY',
        ctx.buildSignalsCsv(bcc).indexOf('CALLBACK_NAME_ONLY') !== -1);
  const exact = sig();
  check('an exact-name callback still corroborates',
        exact._callbackLooseOnly === false && ctx.hasCorroboratingSignal(exact) === true);
  // The review's case: a freelancer cc'ing her own work address must not
  // match herself through another recipient's local part.
  check('"Mary Jones" cc\'ing mary.jones@company.com does not match herself',
        sig({ from: 'Mary Jones <mj.design@gmail.com>',
              to: 'Geoff C Freedman <geoff.c.freedman@gmail.com>, mary.jones@company.com' })
          .callbackPhishing === false);

  // ── Linear time on attacker-sized input (both were quadratic in the draft) ──
  let t0 = Date.now();
  ctx.deobfuscatePhoneText('1' + 'o'.repeat(65535));
  const oMs = Date.now() - t0;
  check('deobfuscatePhoneText on "1" + 64K o\'s is linear (' + oMs + ' ms < 500)', oMs < 500);
  t0 = Date.now();
  const bigTo = sig({ to: 'a'.repeat(100000) });
  const toMs = Date.now() - t0;
  check('a 100 KB To header with no @ is linear (' + toMs + ' ms < 1000)',
        toMs < 1000 && bigTo.selfNamedSender === false);
  check('a toll-free run inside a URL id is not a phone number',
        sig({ phone: 'see https://x.example/?id=a8445550123b' }).callbackPhishing === false);
  check('"order #8775551234" is not a phone number',
        sig({ phone: 'ref order #8775551234' }).callbackPhishing === false);
}

console.log('\n=== Signal 11 / Rule 10: voicemail lure in an unknown-sender calendar invite ===');
{
  // Shape of the 2026-09-30 phish: a real Google Calendar invite from a
  // compromised Workspace account, "Listen to voicemail" wrapped by Calendar
  // in google.com/url and pointing at the typosquat strykertraiilers.com.
  const PAYLOAD = 'https://www.google.com/url?q=https%3A%2F%2Fstrykertraiilers.com&amp;sa=D&amp;source=calendar';
  function invite(o) {
    o = Object.assign({
      subject: 'Invitation from an unknown sender: New Voice Message Notification Received @ Wed Sep 30, 2026 (geoff.c.freedman@gmail.com)',
      from: 'Ken Roberts <ken.roberts@lakeviewmillworks.com>',
      body: 'NEW Voice Message Notification. A voice message was recently recorded in your inbox. Listen to voicemail',
      href: PAYLOAD,
      calendar: true
    }, o);
    const m = blacklistMessage('mCAL');
    m.getFrom = () => o.from;
    m.getSubject = () => o.subject;
    m.getPlainBody = () => o.body;
    const html = '<p>' + o.body + '</p><a href="' + o.href + '">Listen to voicemail</a>' +
                 '<a href="https://calendar.google.com/calendar/event?action=VIEW">View</a>';
    m.getBody = () => html;
    m.getRawContent = () => 'To: geoff.c.freedman@gmail.com\r\n' +
      'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\n' +
      'Content-Type: text/html\r\n\r\n' + html + '\r\n--b\r\n' +
      (o.calendar ? 'Content-Type: text/calendar; charset="UTF-8"; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\n--b--' : '--b--');
    return m;
  }
  const lure = (o) => makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } })
                        .collectSignals(invite(o)).calendarLure === true;

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  const sig = ctx.collectSignals(invite());
  check('the real phish shape fires Signal 11', sig.calendarLure === true, JSON.stringify(sig));
  check('...is judged spam under Rule 10',
        ctx.makeVerdict(sig) === true && ctx.getRuleFromSignals(sig).rule === 'Rule 10',
        ctx.getRuleFromSignals(sig).rule);
  check('...corroborates a Gmail spam verdict (dies on the next Spam review)',
        ctx.hasCorroboratingSignal(sig) === true);
  check('...appears as CALENDAR_LURE in the log', ctx.buildSignalsCsv(sig).indexOf('CALENDAR_LURE') !== -1);
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = invite();
    const th = fakeThread([m], c.calls);
    c.disposeDetectedMessage(m, th, c.collectSignals(m), true);
    check('Rule 10 PERMANENTLY DELETES (user\'s explicit call)',
          c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c.calls.map(x => x.op)));
  }

  // Each guard closes an innocent reading.
  check('no text/calendar part (not a real invite) -> no fire', lure({ calendar: false }) === false);
  check('"content-type: text/calendar" in body text is not a MIME part -> no fire',
        lure({ calendar: false, body: 'Listen to voicemail. see content-type: text/calendar' }) === false);
  check('a title continuing past a newline still matches (parity with Python re.S)',
        lure({ subject: 'Invitation from an unknown sender: x\nNew Voicemail waiting' }) === true);
  check('a KNOWN organiser ("Invitation:", no unknown-sender marker) -> no fire',
        lure({ subject: 'Invitation: New Voice Message Notification @ Wed Sep 30, 2026' }) === false);
  check('no voicemail/fax lure in the TITLE (a normal new-contact invite) -> no fire',
        lure({ subject: 'Invitation from an unknown sender: Intro call @ Wed Sep 30, 2026' }) === false);
  check('"voicemail" only in the description (recruiter: "I\'ll leave a voicemail") -> no fire',
        lure({ subject: 'Invitation from an unknown sender: Phone screen @ Wed Sep 30, 2026',
               body: 'I\'ll call you; if I miss you I\'ll leave a voicemail.' }) === false);
  check('hyphenated "Voice-Mail" in the title still fires',
        lure({ subject: 'Invitation from an unknown sender: New Voice-Mail waiting' }) === true);
  check('"Audio Message" in the title fires',
        lure({ subject: 'Invitation from an unknown sender: Audio Message for you' }) === true);
  check('payload is a Zoom link -> no fire', lure({ href: 'https://us02web.zoom.us/j/123456789' }) === false);
  check('payload is a Google Meet link -> no fire', lure({ href: 'https://meet.google.com/abc-defg-hij' }) === false);
  check('payload is the sender\'s own domain -> no fire',
        lure({ href: 'https://www.google.com/url?q=https%3A%2F%2Flakeviewmillworks.com%2Fvm' }) === false);
  check('an UNWRAPPED off-domain link also fires', lure({ href: 'https://strykertraiilers.com/vm' }) === true);
  check('a phone number is NOT a payload (every Meet/Zoom invite has dial-in numbers)',
        lure({ href: 'mailto:x@y.z', body: 'Join by phone (US) +1 650-555-0134 PIN: 123 456' }) === false);
  check('Meet dial-in link (tel.meet) -> no fire', lure({ href: 'https://tel.meet/abc-defg-hij?pin=123' }) === false);
  check('Calendly link -> no fire', lure({ href: 'https://calendly.com/someone/30min' }) === false);
  check('Teams personal meeting (teams.live.com) -> no fire',
        lure({ href: 'https://teams.live.com/meet/9876543210' }) === false);
  check('a payload hosted on Google Sites/Docs STILL fires (not all of google.com is safe)',
        lure({ href: 'https://www.google.com/url?q=https%3A%2F%2Fsites.google.com%2Fview%2Fvm' }) === true);
  check('the FIRST q= wins in a google.com/url link',
        ctx.unwrapGoogleRedirect('https://www.google.com/url?q=https://evil.example/&x=1&q=https://www.google.com/') ===
        'https://evil.example/');
  check('a malformed google.com/url escape does not throw, and counts as google',
        lure({ href: 'https://www.google.com/url?q=%E0%A4%A' }) === false);
  check('unwrapGoogleRedirect decodes the destination',
        ctx.unwrapGoogleRedirect('https://www.google.com/url?q=https%3A%2F%2Fx.example%2Fa&sa=D') ===
        'https://x.example/a');
}

console.log('\n=== Signal 2g: the full address in a subject is not a name ===');
{
  // Google Calendar appends the attendee's address to every invite subject.
  // Until v6.70.0 that scored Signal 2g on all ~200 of the user's invites.
  const subjOf = (subject) => {
    const m = blacklistMessage('m2g');
    m.getFrom = () => 'Anita Rao <anita@productbc.example>';
    m.getSubject = () => subject;
    m.getRawContent = () => 'To: geoff.c.freedman@gmail.com\r\n\r\nhi';
    return makeCtx().collectSignals(m).clickbaitCount;
  };
  check('a calendar invite ending "(geoff.c.freedman@gmail.com)" scores 0',
        subjOf('Invitation: Quarterly planning @ Thu Oct 8, 2026 10am - 11am (PDT) ' +
               '(geoff.c.freedman@gmail.com)') === 0);
  check('"geoff.c.freedman, Claim Your Free Medicare Kit" still scores',
        subjOf('geoff.c.freedman, Claim Your Free Medicare Kit') >= 1);
  check('address AND bare local part: the bare one still scores',
        subjOf('geoff.c.freedman, your kit (geoff.c.freedman@gmail.com)') >= 1);
}

console.log('\n=== checkFalseNegatives: SpamMissed cannot destroy whitelisted mail ===');
{
  // This path deletes on explicit human instruction, which is sound for one
  // deliberate click and unsound for a mis-click on a multi-select. Applying
  // SpamMissed to forty threads is two keystrokes in Gmail.
  const linked = blacklistMessage('mSM_WL');
  linked.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  linked.getSubject = () => 'Brex is hiring a Director of Product';
  linked.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  linked.getBody = () => '<p>hi</p>';
  const tLinked = fakeThread([linked]);
  tLinked.__labels.push('SpamMissed');

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) =>
    (q.indexOf('SpamMissed') !== -1 ? [tLinked] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);

  const rows = [];
  const orig = ctx.accumulateLogEntry;
  ctx.accumulateLogEntry = function (m, sig, type, opts) {
    rows.push({ id: m.getId(), type, skipArchive: !!(opts && opts.skipArchive) });
    return orig(m, sig, type, opts);
  };

  ctx.checkFalseNegatives();

  check('whitelisted SpamMissed message is NOT deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
  check('whitelisted message is not moved to SPAM either',
        !ctx.calls.some(c => c.op === 'modify' && (c.add || []).indexOf('SPAM') !== -1));
  check('the refusal is logged to the Sheet',
        rows.some(r => r.type === 'SPAM_MISSED_REFUSED_WHITELISTED'),
        'rows=' + JSON.stringify(rows));
  const refusal = rows.find(r => r.type === 'SPAM_MISSED_REFUSED_WHITELISTED');
  check('refusal is NOT archived to Drive (nothing destroyed)',
        !!refusal && refusal.skipArchive === true, JSON.stringify(rows));
  check('SpamMissed is REMOVED so the refusal does not repeat every cycle',
        tLinked.__ops.some(o => o.op === 'removeLabel' && o.label === 'SpamMissed'),
        JSON.stringify(tLinked.__ops));
  check('and the review label is ADDED so the user can see the refusal',
        tLinked.__labels.indexOf('SuspectedSpam') !== -1,
        JSON.stringify(tLinked.__labels));
}

console.log('\n=== checkFalseNegatives: a NON-whitelisted SpamMissed IS deleted ===');
{
  // The feature must still work — the user asked for this one to go.
  const junk = blacklistMessage('mSM_OK');   // team@your.finrisex.com
  const tJunk = fakeThread([junk]);
  tJunk.__labels.push('SpamMissed');

  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  // Shared sink: label ops interleave with Gmail ops in ctx.calls, so the
  // ordering invariant below is actually provable.
  const tJunkS = fakeThread([junk], ctx.calls);
  tJunkS.__labels.push('SpamMissed');
  ctx.GmailApp.search = (q) => (q.indexOf('SpamMissed') !== -1 ? [tJunkS] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.checkFalseNegatives();

  const deleted = ctx.calls.filter(c => c.op === 'batchDelete')
                           .reduce((a, c) => a.concat(c.ids), []);
  check('non-whitelisted SpamMissed message IS deleted', deleted.indexOf('mSM_OK') !== -1,
        'deleted=' + JSON.stringify(deleted));

  const rmIdx  = ctx.calls.findIndex(c => c.op === 'removeLabel' && c.label === 'SpamMissed');
  const delIdx = ctx.calls.findIndex(c => c.op === 'batchDelete');
  check('SpamMissed label was actually removed', rmIdx !== -1, JSON.stringify(ctx.calls));
  check('and removed BEFORE the delete (a deleted thread cannot be relabelled)',
        rmIdx !== -1 && delIdx !== -1 && rmIdx < delIdx,
        'removeLabel@' + rmIdx + ' batchDelete@' + delIdx);
}

console.log('\n=== checkFalseNegatives: unarchivable is refused, once, visibly ===');
{
  // Previously the label was removed BEFORE the archive check, so this branch
  // dropped the message silently and the comment promising a retry was false.
  const junk = blacklistMessage('mSM_NOARCH');
  const tJunk = fakeThread([junk]);
  tJunk.__labels.push('SpamMissed');

  const ctx = makeCtx();   // no SPAM_LOG_FOLDER_ID -> archive fails
  ctx.GmailApp.search = (q) => (q.indexOf('SpamMissed') !== -1 ? [tJunk] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.checkFalseNegatives();

  check('unarchivable message is NOT deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('SpamMissed is swapped for the review label, not kept',
        tJunk.__ops.some(o => o.op === 'removeLabel' && o.label === 'SpamMissed') &&
        tJunk.__labels.indexOf('SuspectedSpam') !== -1,
        JSON.stringify(tJunk.__ops) + ' labels=' + JSON.stringify(tJunk.__labels));

  // The reason it must not be kept: accumulateLogEntry() buffers its Sheets row
  // BEFORE the archive check, so a retained label meant a duplicate row and two
  // getRawContent() fetches every cycle — measured at 288 rows/day.
  const before = ctx.calls.filter(c => c.op === 'batchDelete').length;
  ctx.GmailApp.search = () => [];   // label swapped, so the search no longer matches
  ctx.checkFalseNegatives();
  check('a second cycle does no further work',
        ctx.calls.filter(c => c.op === 'batchDelete').length === before);
}

console.log('\n=== checkFalseNegatives: edge cases the review asked for ===');
{
  // (a) whitelisted message is NOT messages[0]. markAsSpam()'s no-Advanced-
  // Service fallback is thread.moveToSpam(), which moves the whole thread, so
  // a whitelisted sibling must veto the delete.
  const junk = blacklistMessage('mSIB_JUNK');
  const wl = blacklistMessage('mSIB_WL');
  wl.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  wl.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  wl.getBody = () => '<p>hi</p>';
  const tSib = fakeThread([junk, wl]);
  tSib.__labels.push('SpamMissed');

  let ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('SpamMissed') !== -1 ? [tSib] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.checkFalseNegatives();
  check('a whitelisted SIBLING vetoes the delete',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));

  // (b) getFrom() throws -> isWhitelistedSender fails safe to true -> refused
  const bad = blacklistMessage('mSM_BADFROM');
  bad.getFrom = () => { throw new Error('malformed From header'); };
  const tBad = fakeThread([bad]);
  tBad.__labels.push('SpamMissed');
  ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.GmailApp.search = (q) => (q.indexOf('SpamMissed') !== -1 ? [tBad] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.checkFalseNegatives();
  check('an unreadable From is refused, not deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));

  // (c) whitelisted AND unarchivable -> the whitelist guard must win, and the
  // outcome must still be visible rather than silent.
  const both = blacklistMessage('mSM_BOTH');
  both.getFrom = () => 'LinkedIn <jobalerts-noreply@linkedin.com>';
  both.getRawContent = () => 'Received: from mail.linkedin.com\r\n\r\nhi';
  both.getBody = () => '<p>hi</p>';
  const tBoth = fakeThread([both]);
  tBoth.__labels.push('SpamMissed');
  ctx = makeCtx();   // no SPAM_LOG_FOLDER_ID either
  ctx.GmailApp.search = (q) => (q.indexOf('SpamMissed') !== -1 ? [tBoth] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.checkFalseNegatives();
  check('whitelisted AND unarchivable: not deleted',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
  check('whitelisted AND unarchivable: outcome still visible',
        tBoth.__labels.indexOf('SuspectedSpam') !== -1,
        JSON.stringify(tBoth.__labels));
}

console.log('\n=== the recheck path HOLDS, it never deletes ===');
{
  // Mail the user already read and kept, which a newly deployed pattern now
  // scores as spam. Until v6.48.0 this permanently deleted up to 20 such
  // messages within a minute of every deploy.
  const ctx = makeCtx();
  const msg = blacklistMessage('mRECHECK');
  const thread = fakeThread([msg]);

  const held = ctx.holdForReview(msg, thread, 'recheck after pattern change');

  check('reports success', held === true);
  check('issues NO batchDelete',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls));
  check('never adds the SPAM label',
        ctx.calls.filter(c => c.op === 'modify' && c.add.indexOf('SPAM') !== -1).length === 0);
  check('archives out of the inbox',
        ctx.calls.some(c => c.op === 'modify' && c.rm.indexOf('INBOX') !== -1));
  check('labels SuspectedSpam for review',
        thread.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(thread.__labels));
  check('labels SpamChecked so it is not re-held every cycle',
        thread.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(thread.__labels));
  check('not mislabelled Phishing (no Rule 7 involved)',
        thread.__labels.indexOf('Phishing') === -1);
}

console.log('\n=== destroySpam() sweeps ONLY what this detector condemned ===');
{
  // mOURS carries the purge tag (we judged and archived it); mGMAIL does not
  // (Gmail's classifier filed it and we never evaluated it).
  const ctx = makeCtx({ spamFolder: { mOURS: ['Label_PURGE'], mGMAIL: [] } });
  ctx.destroySpam();

  const listed = ctx.calls.filter(c => c.op === 'list');
  const deleted = ctx.calls.filter(c => c.op === 'batchDelete')
                           .reduce((a, c) => a.concat(c.ids), []);
  check('sweep scoped by label intersection, not a q: filter',
        listed.length > 0 &&
        listed[0].labelIds.indexOf('SPAM') !== -1 &&
        listed[0].labelIds.indexOf('Label_PURGE') !== -1 &&
        listed[0].q === null,
        JSON.stringify(listed[0]));
  check('our own verdict IS deleted', deleted.indexOf('mOURS') !== -1,
        'deleted=' + JSON.stringify(deleted));
  check('Gmail-classified spam is NOT deleted', deleted.indexOf('mGMAIL') === -1,
        'deleted=' + JSON.stringify(deleted));
}

console.log('\n=== destroySpam() never deletes a message quarantined this run ===');
{
  const ctx = makeCtx({ spamFolder: { mQUAR: ['Label_PURGE'], mOTHER: ['Label_PURGE'] } });
  const msg = phishMessage('mQUAR');
  ctx.disposeDetectedMessage(msg, fakeThread([msg]), ctx.collectSignals(msg));
  ctx.destroySpam();

  const deleted = ctx.calls.filter(c => c.op === 'batchDelete')
                           .reduce((a, c) => a.concat(c.ids), []);
  check('quarantined id excluded from the sweep', deleted.indexOf('mQUAR') === -1,
        'deleted=' + JSON.stringify(deleted));
  check('the sweep still runs for other condemned spam',
        deleted.indexOf('mOTHER') !== -1, 'deleted=' + JSON.stringify(deleted));
}

console.log('\n=== the sweep refuses to run if it cannot identify our verdicts ===');
{
  const ctx = makeCtx({ spamFolder: { mGMAIL: [] } });
  // Label resolution fails entirely — the safe answer is to sweep nothing
  // rather than fall back to deleting the whole folder.
  ctx.Gmail.Users.Labels.list = () => { throw new Error('API down'); };
  ctx.Gmail.Users.Labels.create = () => { throw new Error('API down'); };
  ctx.destroySpam();
  check('no batchDelete when the purge label cannot be resolved',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0);
}

// ---------------------------------------------------------------------------
// The two rule cascades must agree — exhaustively
// ---------------------------------------------------------------------------
//
// makeVerdict() (Verdict.gs) returns a boolean. getRuleFromSignals()
// (Flush.gs) re-implements the SAME twelve rules in the same order to return a
// rule name. disposeDetectedMessage() then routes destroy-vs-quarantine off
// getRuleFromSignals(...).rule against DESTRUCTIVE_RULES.
//
// So the decision to PERMANENTLY DESTROY mail is made by a second,
// hand-maintained copy of the cascade, living in the file named for flushing
// the log buffer, and its correspondence to makeVerdict() was guarded only by
// a comment ("Rule order is the contract").
//
// The dangerous divergence does not change isSpam at all: a rule sliding
// between a destructive and a quarantine slot changes only whether the mail is
// recoverable. The 81-fixture parity suite compares JS against PYTHON on both
// values, which catches this only if some fixture happens to trip it — and the
// corpus fires Rule 1 in 51 of 59 convictions and never fires Rules 3 or 6.
//
// The signal space is small enough to check completely, so check it completely:
// 19 booleans x clickbaitCount 0..4 = 2621440 combinations, in a few seconds.
{
  console.log('\n=== the two rule cascades must agree (exhaustive) ===');
  const ctx = makeCtx();
  const BOOLS = ['bulkEmailService', 'blacklistedSender', 'blacklistedSenderDomain', 'fearMongering',
                 'marketingFormat', 'suspiciousFromName',
                 'emptySubjectWithAttachment', 'serviceImpersonation',
                 'brandMismatchedCta', 'freeMailRandomLocal', 'callbackPhishing',
                 'selfNamedSender', 'calendarLure', 'headlineFromName',
                 'attachmentPayloadScam', 'sponsoredAdTemplate', 'blacklistedRelayIdentity',
                 'millFooterAddress', 'pitchScore', 'fakeTldSender', 'gamblingPromo', 'accountReviewLure'];

  // Guard the guard: if collectSignals() grows a signal this list does not
  // know about, the sweep below silently stops being exhaustive.
  const live = Object.keys(ctx.collectSignals(phishMessage('mX')) || {})
    .filter(k => k.charAt(0) !== '_' && k !== 'clickbaitCount').sort();
  check('the exhaustive sweep covers every boolean signal (' + live.length + ')',
        live.join(',') === BOOLS.slice().sort().join(','),
        'live=' + live.join(',') + ' swept=' + BOOLS.slice().sort().join(','));

  const STRONG = ['blacklistedSender', 'serviceImpersonation', 'brandMismatchedCta',
                  'freeMailRandomLocal', 'callbackPhishing', 'emptySubjectWithAttachment',
                  'selfNamedSender', 'calendarLure', 'attachmentPayloadScam',
                  'sponsoredAdTemplate', 'blacklistedRelayIdentity', 'millFooterAddress', 'pitchScore',
                  'fakeTldSender', 'gamblingPromo', 'accountReviewLure'];
  let combos = 0, disagreements = [], uncorroborated = [], offSpec = [];
  for (let mask = 0; mask < (1 << BOOLS.length); mask++) {
    for (let cb = 0; cb <= 4; cb++) {
      const sig = { clickbaitCount: cb };
      for (let i = 0; i < BOOLS.length; i++) sig[BOOLS[i]] = !!(mask & (1 << i));
      const isSpam = ctx.makeVerdict(sig) === true;
      const rule   = ctx.getRuleFromSignals(sig).rule;
      const corroborated = ctx.hasCorroboratingSignal(sig) === true;
      // Anything the inbox would delete, the Spam folder must not make wait.
      // No exemptions since v6.100.0: Rules 13 and 14 DELETE like the other inbox convictions, so
      // every one of them must also corroborate a Gmail Spam verdict.
      if (isSpam && !corroborated && uncorroborated.length < 5) {
        uncorroborated.push('rule=' + rule + ' fired=' +
          BOOLS.filter(k => sig[k]).concat(cb ? ['clickbait=' + cb] : []).join('+'));
      }
      // The spec, stated independently: a strong signal, or 2+ weak points.
      const weak = cb + (sig.fearMongering ? 1 : 0) + (sig.marketingFormat ? 1 : 0) +
                   (sig.suspiciousFromName || sig.headlineFromName ? 1 : 0);
      const expected = STRONG.some(k => sig[k]) || weak >= 2;
      if (corroborated !== expected && offSpec.length < 5) {
        offSpec.push('expected=' + expected + ' fired=' +
          BOOLS.filter(k => sig[k]).concat(cb ? ['clickbait=' + cb] : []).join('+'));
      }
      // Rule NAMES, not just isSpam: Rule 11 is the only rule sponsoredAdTemplate can
      // be the sole cause of, so it must be named exactly then and only then.
      const soleEsp = sig.sponsoredAdTemplate && cb === 0 &&
                      BOOLS.every(k => k === 'sponsoredAdTemplate' || !sig[k]);
      if (soleEsp && rule !== 'Rule 11' && offSpec.length < 5) {
        offSpec.push('rule-name: sponsoredAdTemplate alone -> ' + rule);
      }
      if (rule === 'Rule 11' && !sig.sponsoredAdTemplate && offSpec.length < 5) {
        offSpec.push('rule-name: Rule 11 without sponsoredAdTemplate');
      }
      // Rule 12 is last: blacklistedRelayIdentity alone must be named Rule 12, and
      // Rule 12 must never be named without it.
      const soleRelay = sig.blacklistedRelayIdentity && cb === 0 &&
                        BOOLS.every(k => k === 'blacklistedRelayIdentity' || !sig[k]);
      if (soleRelay && rule !== 'Rule 12' && offSpec.length < 5) {
        offSpec.push('rule-name: blacklistedRelayIdentity alone -> ' + rule);
      }
      if (rule === 'Rule 12' && !sig.blacklistedRelayIdentity && offSpec.length < 5) {
        offSpec.push('rule-name: Rule 12 without blacklistedRelayIdentity');
      }
      // Rules 13 and 14 come after Rule 12: millFooterAddress alone must be named Rule 13, and Rule 13
      // must never be named without it.
      const soleFooter = sig.millFooterAddress && cb === 0 &&
                         BOOLS.every(k => k === 'millFooterAddress' || !sig[k]);
      if (soleFooter && rule !== 'Rule 13' && offSpec.length < 5) {
        offSpec.push('rule-name: millFooterAddress alone -> ' + rule);
      }
      if (rule === 'Rule 13' && !sig.millFooterAddress && offSpec.length < 5) {
        offSpec.push('rule-name: Rule 13 without millFooterAddress');
      }
      // Rule 14 is last: pitchScore alone must be named Rule 14, never without it.
      const solePitch = sig.pitchScore && cb === 0 &&
                        BOOLS.every(k => k === 'pitchScore' || !sig[k]);
      if (solePitch && rule !== 'Rule 14' && offSpec.length < 5) {
        offSpec.push('rule-name: pitchScore alone -> ' + rule);
      }
      if (rule === 'Rule 14' && !sig.pitchScore && offSpec.length < 5) {
        offSpec.push('rule-name: Rule 14 without pitchScore');
      }
      combos++;
      if (isSpam !== (rule !== 'NONE') && disagreements.length < 5) {
        disagreements.push('rule=' + rule + ' isSpam=' + isSpam + ' fired=' +
          BOOLS.filter(k => sig[k]).concat(cb ? ['clickbait=' + cb] : []).join('+'));
      }
    }
  }
  check('makeVerdict agrees with getRuleFromSignals on all ' + combos +
        ' signal combinations', disagreements.length === 0,
        disagreements.join(' | '));
  check('every inbox conviction also corroborates a Gmail spam verdict (' +
        combos + ' combinations)', uncorroborated.length === 0,
        uncorroborated.join(' | '));
  check('corroboration = a strong signal or 2+ weak points, on all ' + combos +
        ' combinations', offSpec.length === 0, offSpec.join(' | '));
}

console.log('\n=== Maintenance: body extraction, recheck window, step isolation (v6.82.0) ===');
{
  // ---- Gap 1: a throw while extracting the body must not discard every signal.
  const ctx = makeCtx();
  // Throw on the FIRST call only (the body extraction). Signal 14 calls
  // stripHtmlTags() later inside its own try and bumps signalsSkipped itself,
  // which would mask a body-extraction path that forgot to.
  const realStrip = ctx.stripHtmlTags;
  let stripCalls = 0;
  ctx.stripHtmlTags = (h) => { if (stripCalls++ === 0) throw new Error('boom'); return realStrip(h); };
  const m = phishMessage('mBODY');          // brand-mismatched CTA lives in the HTML, not the body
  m.getPlainBody = () => '';                // HTML-only: forces the stripHtmlTags fallback
  const errors = [];
  ctx.logError = (x) => errors.push(String(x));
  const sig = ctx.collectSignals(m);
  check('a throw in body extraction does not abort collectSignals', sig !== null && typeof sig === 'object');
  check('...the signals that do not need the body still fire (brand-mismatched CTA)',
        sig && sig.brandMismatchedCta === true, JSON.stringify(sig));
  check('...and the verdict is marked degraded, so it is not a trusted "clean"',
        sig && sig._degraded === true);
  check('...and the failure is logged', errors.some(e => e.indexOf('Body extraction threw') !== -1),
        JSON.stringify(errors));
  stripCalls = 0;   // re-arm: the next analyzeMessage() throws on its body extraction again
  const clean = phishMessage('mBODY2');
  clean.getFrom = () => 'A <a@example.org>'; clean.getBody = () => '<p>hello</p>'; clean.getPlainBody = () => '';
  const v = ctx.analyzeMessage(clean);
  check('a clean-looking message with a failed body is unevaluated:error (retried), never silently clean',
        v.isSpam === false && v.unevaluated === 'error', JSON.stringify({ s: v.isSpam, u: v.unevaluated }));

  // ---- Gap 2: the recheck window.
  const win = (widen, n) => {
    const c = makeCtx();
    const seen = [], logs = [];
    c.GmailApp.search = (q, start, limit) => {
      seen.push({ q, start, limit });
      return Array.from({ length: n }, () => ({ __messages: [] }));
    };
    c.logInfo = (x) => logs.push(String(x));
    c.recheckRecentSpamChecked(widen);
    return { seen, logs };
  };
  check('the routine recheck asks for 20 threads', win(false, 0).seen[0].limit === 20);
  check('the forced post-deploy recheck asks for 50 threads', win(true, 0).seen[0].limit === 50);
  check('a full routine window says so (20 of 20)',
        win(false, 20).logs.some(l => l.indexOf('Recheck window full (20 threads)') !== -1));
  check('a full forced window says so (50 of 50)',
        win(true, 50).logs.some(l => l.indexOf('Recheck window full (50 threads)') !== -1));
  check('a window with room (19 of 20) stays silent',
        !win(false, 19).logs.some(l => l.indexOf('Recheck window full') !== -1));
  check('the window query is unchanged (inbox + SpamChecked, no Phishing, no restored mail (v6.103.0), 2 days)',
        /in:inbox label:SpamChecked -label:Phishing -label:SpamRestored newer_than:2d/.test(win(true, 0).seen[0].q), win(true, 0).seen[0].q);

  // The wall-clock stop: a recheck that has spent its budget leaves the rest for next time.
  {
    const c = makeCtx();
    const logs = [];
    c.GmailApp.search = () => Array.from({ length: 10 }, () => ({ __messages: [] }));
    c.logInfo = (x) => logs.push(String(x));
    let t = 0;
    const RealDate = require('vm').runInContext('Date', c);   // built-ins live inside the context
    c.Date = class extends RealDate { static now() { const v = t; t += 120000; return v; } };   // 0, 120 s, 240 s ... per call
    c.recheckRecentSpamChecked(true);
    // startedAt = 0, so the check at i=0 sees EXACTLY 120 s: not past the budget
    // (a `>=` or a 110 s budget would stop at 0); the check at i=1 sees 240 s.
    check('a recheck past its 120 s budget stops at the first check over it, and says where',
          logs.some(l => /Recheck stopped at 1 of 10 threads/.test(l)), JSON.stringify(logs));
    check('...and reports the threads it dropped as NOT re-evaluated',
          logs.some(l => /remaining 9 were NOT re-evaluated/.test(l)), JSON.stringify(logs));
    check('...and stops ONCE (a `continue` would log on every remaining thread)',
          logs.filter(l => l.indexOf('Recheck stopped') !== -1).length === 1, JSON.stringify(logs));
    const quick = makeCtx(); const qlogs = [];
    quick.GmailApp.search = () => Array.from({ length: 10 }, () => ({ __messages: [] }));
    quick.logInfo = (x) => qlogs.push(String(x));
    quick.recheckRecentSpamChecked(true);
    check('a fast recheck is not cut short', !qlogs.some(l => l.indexOf('Recheck stopped') !== -1));
  }

  // ---- Gap 3: one failing step must not skip the rest, and the early version
  // marker must still stop a repeat forced cycle.
  const run = (throwing) => {
    const c = makeCtx({ props: { LAST_SEEN_VERSION: '0.0.0' } });
    const order = [], errs = [];
    const step = (name) => (...a) => { order.push(name + (a.length ? '(' + a.join(',') + ')' : '')); if (throwing.indexOf(name) !== -1) throw new Error(name + ' down'); };
    ['checkFalseNegatives', 'destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot',
     'sweepSpamFolderCopies', 'recheckRecentSpamChecked'].forEach(n => { c[n] = step(n); });
    c.logError = (x) => errs.push(String(x));
    c.runPeriodicMaintenance();
    const ver = require('vm').runInContext('SCRIPT_VERSION', c);
    return { c, order, errs, ver, again: () => { const before = order.length; c.runPeriodicMaintenance(); return order.length - before; } };
  };
  const ALL = ['checkFalseNegatives', 'destroySpam', 'reviewGmailSpam(true)', 'writeSpamFolderSnapshot',
               'sweepSpamFolderCopies', 'recheckRecentSpamChecked(true)'];
  const ok = run([]);
  check('a forced cycle runs every step in order, passing versionChanged to the two that need it',
        JSON.stringify(ok.order) === JSON.stringify(ALL), JSON.stringify(ok.order));
  const bad = run(['destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot']);
  check('three throwing steps do not stop the recheck from running',
        bad.order[bad.order.length - 1] === 'recheckRecentSpamChecked(true)', JSON.stringify(bad.order));
  check('every step still ran despite the throws', bad.order.length === ALL.length, JSON.stringify(bad.order));
  check('each failure is logged by name',
        ['destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot'].every(
          n => bad.errs.some(e => e.indexOf('Maintenance step ' + n + ' threw') !== -1)), JSON.stringify(bad.errs));
  check('LAST_SEEN_VERSION is recorded even when steps throw',
        bad.c.props.LAST_SEEN_VERSION === bad.ver, bad.c.props.LAST_SEEN_VERSION);
  check('LAST_RECHECK_TS and LAST_MAINTENANCE_TS are written despite the throws',
        !!bad.c.props.LAST_RECHECK_TS && !!bad.c.props.LAST_MAINTENANCE_TS);
  check('the early version marker still blocks a second forced cycle (quota guard)',
        bad.again() === 0);
  // The failure must be COUNTED, not just logged: logError() increments nothing,
  // so before this a swallowed step reported errors=0 and Health status OK.
  {
    const c = makeCtx({ props: { LAST_SEEN_VERSION: '0.0.0' } });
    const beats = [];
    ['checkFalseNegatives', 'reviewGmailSpam', 'writeSpamFolderSnapshot', 'sweepSpamFolderCopies',
     'recheckRecentSpamChecked'].forEach(n => { c[n] = () => {}; });
    c.destroySpam = () => { throw new Error('destroySpam down'); };
    c.logRunHeartbeat = (s) => beats.push(s);
    c.processInbox();
    check('processInbox emits one heartbeat', beats.length === 1, JSON.stringify(beats));
    check('a swallowed maintenance failure reaches the heartbeat as errors >= 1 (status ERRORS, not OK)',
          beats.length === 1 && beats[0].errors >= 1 && !beats[0].runError, JSON.stringify(beats));
    // The counter is per RUN: a later clean run in the same execution must not inherit it.
    c.destroySpam = () => {};
    c.props.LAST_SEEN_VERSION = '0.0.0';
    c.processInbox();
    check('the failure counter is reset each run (a later clean run reports errors = 0)',
          beats.length === 2 && beats[1].errors === 0, JSON.stringify(beats));
    const ok = makeCtx({ props: { LAST_SEEN_VERSION: '0.0.0' } });
    const okBeats = [];
    ['checkFalseNegatives', 'destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot',
     'sweepSpamFolderCopies', 'recheckRecentSpamChecked'].forEach(n => { ok[n] = () => {}; });
    ok.logRunHeartbeat = (s) => okBeats.push(s);
    ok.processInbox();
    check('a clean run still reports errors = 0',
          okBeats.length === 1 && okBeats[0].errors === 0, JSON.stringify(okBeats));
  }
  // EVERY step, alone: each is isolated, each is counted, the cycle completes.
  ['checkFalseNegatives', 'destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot',
   'sweepSpamFolderCopies', 'recheckRecentSpamChecked'].forEach((name) => {
    const r = run([name]);
    check('a throwing ' + name + ' is contained: every step still runs and the cycle completes',
          r.order.length === ALL.length && !!r.c.props.LAST_MAINTENANCE_TS &&
          r.errs.some(e => e.indexOf('Maintenance step ' + name + ' threw') !== -1),
          JSON.stringify({ order: r.order, errs: r.errs }));
    const c2 = makeCtx({ props: { LAST_SEEN_VERSION: '0.0.0' } });
    const beats2 = [];
    ['checkFalseNegatives', 'destroySpam', 'reviewGmailSpam', 'writeSpamFolderSnapshot',
     'sweepSpamFolderCopies', 'recheckRecentSpamChecked'].forEach(n => { c2[n] = () => {}; });
    c2[name] = () => { throw new Error(name + ' down'); };
    c2.logRunHeartbeat = (s) => beats2.push(s);
    c2.processInbox();
    check('a throwing ' + name + ' reaches the heartbeat as errors >= 1',
          beats2.length === 1 && beats2[0].errors >= 1 && !beats2[0].runError, JSON.stringify(beats2));
  });
}

console.log('\n=== ONE weak signal no longer skips the Spam-folder grace period ===');
{
  // "Storage 100% Full", FEAR only: was deleted the same run pre-v6.66.0.
  const m = blacklistMessage('mFEAR1');
  m.getFrom = () => 'Alerts <alert-3400@example-alerts.com>';
  m.getSubject = () => 'Weekly digest';
  m.getRawContent = () => 'Received: from x\r\n\r\nhi';
  m.getBody = () => '<p>hi</p>';
  const thread = fakeThread([m]);
  const ctx = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
  ctx.collectSignals = () => ({ clickbaitCount: 0, fearMongering: true });
  ctx.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [thread] : []);
  ctx.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
  ctx.reviewGmailSpam();
  check('a single weak signal does NOT delete from the Spam folder',
        ctx.calls.filter(c => c.op === 'batchDelete').length === 0,
        JSON.stringify(ctx.calls.filter(c => c.op === 'batchDelete')));
  check('it is marked reviewed and left for the grace period',
        thread.__labels.indexOf('SpamChecked') !== -1, JSON.stringify(thread.__labels));
  check('two weak points DO corroborate',
        ctx.hasCorroboratingSignal({ clickbaitCount: 1, fearMongering: true }) === true);
  check('one weak point does not',
        ctx.hasCorroboratingSignal({ clickbaitCount: 1 }) === false);
}

console.log('\n=== Signal 14 / Rule 11: sponsored-ad template (deletes) ===');
{
  const ctx = makeCtx();
  const DISC = 'This is an advertisement.';
  const HEAD = 'Sponsored Content';
  const ADV = 'If you no longer wish to receive promotional messages from this advertiser, please unsubscribe below.';
  const CRED = 'Sponsored by A. Sponsored by B.';
  const CRED3 = CRED + ' Sponsored by C.';
  const FROM = 'Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>';
  const msg = (o) => {
    o = Object.assign({ from: FROM, plain: '', html: '', subject: 'Weekly digest',
                        raw: 'Received: from x\r\n\r\nhi' }, o || {});
    const m = phishMessage('mH14');
    m.getFrom = () => o.from;
    m.getSubject = () => o.subject;
    m.getRawContent = () => o.raw;
    m.getPlainBody = () => o.plain;
    m.getBody = () => o.html;
    return m;
  };
  const fires = (o) => ctx.collectSignals(msg(o)).sponsoredAdTemplate === true;
  const T = (body) => ({ plain: body, html: '<p>' + body + '</p>' });

  {
    // Pin the pattern ORDER in the shipped source: the signal indexes the array,
    // so a reorder changes behaviour and only the Python suite noticed before.
    const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'Patterns.gs'), 'utf8');
    const m = src.indexOf('const SPONSORED_AD_PATTERNS = Object.freeze([') !== -1;
    const pats = Array.from(vm.runInContext('SPONSORED_AD_PATTERNS', ctx));
    check('SPONSORED_AD_PATTERNS is five patterns in the shipped source', !!m && pats.length === 5,
          String(pats.length));
    const probe = ['this is a paid advertisement', 'marketing emails from the sponsor',
                   'sponsored stories', 'sponsored by', 'ad by'];
    // Pattern 4 is the wider credit label, so it also matches the probe for 3.
    const expect = (i, j) => (i === j) || (i === 4 && j === 3);
    check('SPONSORED_AD_PATTERNS order is pinned (each pattern matches its own probe; 4 also matches 3)',
          pats.every((p, i) => probe.every((x, j) => (p.test(x) === expect(i, j)))),
          JSON.stringify(pats.map(p => probe.map(x => p.test(x)))));
    check('the relay credit label (3) does not take "ad by"; the strict one (4) does, but not "promoted by" or "bad by"',
          !pats[3].test('ad by') && pats[4].test('ad by') && !pats[4].test('promoted by') &&
          !pats[4].test('bad by') && !pats[4].test('head by') && !pats[4].test('-ad by'));
    check('"sponsored by" glued to the previous word still counts (tags-deleted view), as in index 3',
          pats[4].test('xsponsored by') && pats[3].test('xsponsored by'));
    // split() splices capture groups into its result and would corrupt every
    // count: a pattern that matches the empty string at group level would show here.
    check('SPONSORED_AD_PATTERNS have no capture groups (Signal 14 counts with split())',
          pats.every(p => new RegExp(p.source + '|').exec('').length === 1));
    check('"this is an ad hoc group" is not a disclaimer', !pats[0].test('this is an ad hoc group'));
    check('"this is an adventure" is not a disclaimer', !pats[0].test('this is an adventure'));
  }

  // The REAL message: the .eml the script archived to Drive when it held the
  // user's copy (53,443 bytes, the size Gmail reports) - the same file the Python
  // parity run reads. It is multipart/mixed with ONE quoted-printable text/html
  // part and no plain part, so decode that the way GmailApp.getBody() would.
  const fs = require('fs'), path = require('path');
  const eml = fs.readFileSync(path.join(__dirname, 'spam_examples',
              'The 1973 Loophole in Trump new financial plan.eml'), 'utf8');
  const split = eml.search(/\r?\n\r?\n/);
  const rawHead = eml.slice(0, split).replace(/\r?\n[ \t]+/g, ' ');   // unfold
  const header = (name) => (rawHead.match(new RegExp('^' + name + ': (.*)$', 'mi')) || [])[1];
  const boundary = '--' + rawHead.match(/boundary="([^"]+)"/)[1];
  const part = eml.slice(split).split(boundary).find(p => /^\s*Content-Type: text\/html/i.test(p));
  const partBody = part.slice(part.search(/\r?\n\r?\n/)).replace(/^\s+/, '');
  const qpDecode = (q) => Buffer.from(q.replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16))), 'latin1').toString('utf8');
  const real = { from: header('From'), subject: header('Subject'), plain: '', html: qpDecode(partBody) };
  check('the fixture is the real multipart/QP message (53 KB, text/html part decoded)',
        eml.length > 50000 && /Quoted-Printable/i.test(part) && real.html.indexOf('<html') !== -1 &&
        real.html.indexOf('=3D') === -1, 'bytes=' + eml.length + ' html=' + real.html.length);
  check('the fixture carries the real From header (quoted display name, as archived)',
        real.from === '"Trend Watchers Lab" <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>', real.from);
  check('the real miss fires Signal 14 (HTML-only, as archived)', fires(real));
  check('...and still fires when a plain part exists but lacks the sponsor block',
        fires(Object.assign({}, real, { plain: 'In 1973, a radical White House policy triggered a historic gold rush.' })));
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = (() => {
      const x = phishMessage('mH14e2e');
      x.getFrom = () => real.from; x.getSubject = () => real.subject;
      x.getRawContent = () => 'Received: from x\r\n\r\nhi';
      x.getPlainBody = () => ''; x.getBody = () => real.html;
      return x;
    })();
    const verdict = c.analyzeMessage(m);
    check('analyzeMessage judges the real miss spam under Rule 11',
          verdict.isSpam === true && c.getRuleFromSignals(verdict.signals).rule === 'Rule 11',
          JSON.stringify({ isSpam: verdict.isSpam, rule: c.getRuleFromSignals(verdict.signals).rule }));
    const th = fakeThread([m], c.calls);
    c.disposeDetectedMessage(m, th, verdict.signals, true);
    check('Rule 11 PERMANENTLY DELETES the real miss (user\'s explicit call)',
          c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c.calls.map(x => x.op)));
  }
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = msg(Object.assign({}, real));
    const th = fakeThread([m], c.calls);
    c.disposeDetectedMessage(m, th, c.collectSignals(m), false);
    check('Rule 11 with NO Drive archive is quarantined, not deleted',
          !c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c.calls.map(x => x.op)));
  }

  // Every conjunct, alone: removing any ONE must flip a case below.
  const FULL = DISC + ' ' + ADV + ' ' + HEAD + ' ' + CRED;
  check('strict shape: disclaimer, sentence, heading, credit twice, fires', fires(T(FULL)));
  // PLAIN ONLY (no html): the tag-stripped HTML path collapses whitespace itself
  // and would mask a missing collapse in the plain-body path.
  check('whitespace runs, NBSP and tabs are collapsed (plain body only)',
        fires({ plain: DISC + '\n\n' + ADV + '\n' + HEAD + '  Sponsored\tby A. Sponsored   by B.', html: '' }));
  check('case-insensitive',
        fires(T('THIS IS AN ADVERTISEMENT. ' + ADV.toUpperCase() + ' SPONSORED CONTENT sponsored BY A. Sponsored by B.')));
  check('no disclaimer does not fire', !fires(T(ADV + ' ' + HEAD + ' ' + CRED)));
  check('no advertiser sentence does not fire (an editorial sponsor block)',
        !fires(T(DISC + ' ' + HEAD + ' ' + CRED)));
  check('no sponsor block heading does not fire', !fires(T(DISC + ' ' + ADV + ' ' + CRED)));
  check('one credit line does not fire', !fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' Sponsored by A.')));
  check('no credit lines does not fire', !fires(T(DISC + ' ' + ADV + ' ' + HEAD)));
  // The reviewer's six editorial shapes, which carried the other three phrases.
  check('a newsletter with sponsors only does not fire',
        !fires(T('Morning digest. Sponsored by Acme. Sponsored by Globex.')));
  check('a Taboola-style module with a disclaimer does not fire',
        !fires(T('Sponsored Content from around the web. ' + CRED + ' ' + DISC)));
  check('a Beehiiv/Morning-Brew sponsor block with a disclosure line does not fire',
        !fires(T('TOGETHER WITH ACME. ' + HEAD + ': ' + CRED + ' ' + DISC +
                 ' You are receiving this because you subscribed.')));
  const FULL_HTML = '<p><b>' + DISC + '</b></p><p><i>' + ADV + '</i></p><b>' + HEAD +
                    '</b><i>Sponsored by <b>A</b></i><i>Sponsored by <b>B</b></i>';
  check('fires from the tag-stripped HTML when the plain part is just "hello"',
        fires({ plain: 'hello', html: FULL_HTML }));
  for (const ws of [' ', '　', ' ', '﻿', ' ']) {
    check('HTML path collapses U+' + ws.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') +
          ' (matches the Python mirror)',
          fires({ plain: 'hello', html: FULL_HTML.split('Sponsored by').join('Sponsored' + ws + 'by') }));
  }
  check('reads the body only: a different sender fires too (no sender condition)',
        fires(Object.assign({ from: 'Jane <jane@gmail.com>' }, T(FULL))));

  // v6.83.0: the 2026-10-24 AutoCamp miss - same network, disclaimer reworded to
  // "paid advertisement", no advertiser sentence. Fires only through the RELAY shape.
  {
    const eml2 = fs.readFileSync(path.join(__dirname, 'spam_examples',
                 'AutoCamp Reg CF ad from Trend Watchers Lab.eml'), 'utf8');
    const sp2 = eml2.search(/\r?\n\r?\n/);
    const head2 = eml2.slice(0, sp2).replace(/\r?\n[ \t]+/g, ' ');
    const hdr2 = (n) => (head2.match(new RegExp('^' + n + ': (.*)$', 'mi')) || [])[1];
    const part2 = eml2.slice(sp2).split('--' + (head2.match(/boundary="([^"]+)"/) || [])[1])
                      .find(p => /^\s*Content-Type: text\/html/i.test(p));
    const html2 = qpDecode(part2.slice(part2.search(/\r?\n\r?\n/)).replace(/^\s+/, ''));
    const autocamp = { from: hdr2('From'), subject: hdr2('Subject'), plain: '', html: html2, raw: eml2 };
    check('the AutoCamp fixture is the real message (Reply-To on the brand domain)',
          /^support@trendwatcherslab\.com$/.test(hdr2('Reply-To')) && html2.indexOf('<html') !== -1,
          String(hdr2('Reply-To')));
    check('the AutoCamp miss fires Signal 14 through the relay shape', fires(autocamp));
    check('...and does NOT fire without its Reply-To header (the sentence is absent)',
          !fires(Object.assign({}, autocamp, { raw: eml2.replace(/^Reply-To:.*$/mi, 'X-Removed: 1') })));
    check('...and does NOT fire when Reply-To is on an unrelated domain',
          !fires(Object.assign({}, autocamp, { raw: eml2.replace(/^Reply-To:.*$/mi, 'Reply-To: help@other.org') })));
    const c2 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m2 = (() => {
      const x = phishMessage('mAutoCamp');
      x.getFrom = () => autocamp.from; x.getSubject = () => autocamp.subject;
      x.getRawContent = () => autocamp.raw;
      x.getPlainBody = () => ''; x.getBody = () => autocamp.html;
      return x;
    })();
    const v2 = c2.analyzeMessage(m2);
    check('analyzeMessage judges the AutoCamp miss spam under Rule 11',
          v2.isSpam === true && c2.getRuleFromSignals(v2.signals).rule === 'Rule 11',
          JSON.stringify({ isSpam: v2.isSpam, rule: c2.getRuleFromSignals(v2.signals).rule }));
    c2.disposeDetectedMessage(m2, fakeThread([m2], c2.calls), v2.signals, true);
    check('Rule 11 PERMANENTLY DELETES the AutoCamp miss (user\'s call: delete, not quarantine)',
          c2.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c2.calls.map(x => x.op)));

    // v6.84.0: the post-deploy RECHECK re-judges mail already kept in the inbox.
    // It held the AutoCamp miss (v6.83.0 deploy) instead of deleting it. Rule 11
    // alone is now archived and then deleted there; every other rule still holds.
    const mkAuto = (id) => {
      const x = phishMessage(id);
      x.getFrom = () => autocamp.from; x.getSubject = () => autocamp.subject;
      x.getRawContent = () => autocamp.raw;
      x.getPlainBody = () => ''; x.getBody = () => autocamp.html;
      return x;
    };
    const recheck = (msgs, props) => {
      const c = makeCtx({ props: props });
      const th = fakeThread(msgs, c.calls);
      // Record Drive writes in the SAME ordered log as the Gmail calls, so the
      // archive-before-delete order is provable.
      const realFolder = c.DriveApp.getFolderById;
      c.DriveApp.getFolderById = (id) => {
        const f = realFolder(id), cf = f.createFile;
        f.createFile = function() { c.calls.push({ op: 'driveCreateFile' }); return cf.apply(this, arguments); };
        return f;
      };
      c.GmailApp.search = () => [th];
      c.GmailApp.getMessagesForThreads = () => [msgs];
      const logs = [];
      c.logInfo = (l) => logs.push(String(l));
      c.recheckRecentSpamChecked(true);
      return { c, th, logs, deleted: c.calls.some(x => x.op === 'batchDelete'),
               archivedOut: c.calls.some(x => x.op === 'modify' && x.rm.indexOf('INBOX') !== -1) };
    };
    {
      const r = recheck([mkAuto('mRC11')], { SPAM_LOG_FOLDER_ID: 'folder123' });
      check('RECHECK: a Rule 11 match is archived to Drive, then PERMANENTLY DELETED', r.deleted,
            JSON.stringify(r.c.calls.map(x => x.op)));
      const ops = r.c.calls.map(x => x.op);
      check('RECHECK: the Drive archive is written BEFORE the delete',
            ops.indexOf('driveCreateFile') !== -1 && ops.indexOf('driveCreateFile') < ops.indexOf('batchDelete'),
            JSON.stringify(ops));
      check('RECHECK: a deleted thread is not also held (no SuspectedSpam label)', r.th.__labels.indexOf('SuspectedSpam') === -1,
            JSON.stringify(r.th.__labels));
      check('RECHECK: the summary line says 1 deleted, 0 held',
            r.logs.some(l => /1 newly-matching.*1 deleted.*0 held/.test(l)), JSON.stringify(r.logs));
    }
    {
      const r = recheck([mkAuto('mRC11b')], {});   // no SPAM_LOG_FOLDER_ID: no Drive archive
      check('RECHECK: a Rule 11 match with NO Drive archive is NOT deleted (the archive gate)', !r.deleted,
            JSON.stringify(r.c.calls.map(x => x.op)));
      check('RECHECK: ...it is held instead (archived out of the inbox, SuspectedSpam)',
            r.archivedOut && r.th.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(r.th.__labels));
    }

    // v6.85.0: the 2026-10-26 "Trump Doesn't Want You To Know This" miss - same mill,
    // credits reworded to "Ad by <name>". Built from the REAL message's HTML (scrubbed:
    // recipient, tokens and tracking removed; detector results proven identical).
    // Its end state is the RECHECK path: it sat in the inbox, SpamChecked, one message.
    {
      const fsx = require('fs'), pathx = require('path');
      const emlx = fsx.readFileSync(pathx.join(__dirname, 'spam_examples',
                   'Trump Doesnt Want You To Know This.eml'), 'utf8');
      const cut = emlx.search(/\r?\n\r?\n/);
      const hx = (n) => (emlx.slice(0, cut).match(new RegExp('^' + n + ': (.*)$', 'mi')) || [])[1];
      const adby = { from: hx('From'), subject: hx('Subject'), raw: emlx, html: emlx.slice(cut).replace(/^\s+/, '') };
      check('the Ad-by fixture carries the mill\'s real From header', 
            adby.from === 'Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>', adby.from);
      check('the Ad-by fixture has "Ad by" credits and NO "Sponsored by" credit (the reword)',
            (adby.html.match(/Ad by/g) || []).length === 4 && !/sponsored by/i.test(adby.html));
      const mkAdBy = (id) => {
        const x = phishMessage(id);
        x.getFrom = () => adby.from; x.getSubject = () => adby.subject;
        x.getRawContent = () => adby.raw; x.getPlainBody = () => ''; x.getBody = () => adby.html;
        return x;
      };
      const cl = makeCtx();
      const vl = cl.analyzeMessage(mkAdBy('mAdBy'));
      check('analyzeMessage judges the Ad-by miss spam under Rule 11',
            vl.isSpam === true && cl.getRuleFromSignals(vl.signals).rule === 'Rule 11',
            JSON.stringify({ isSpam: vl.isSpam, rule: cl.getRuleFromSignals(vl.signals).rule }));
      const r = recheck([mkAdBy('mAdByRC')], { SPAM_LOG_FOLDER_ID: 'folder123' });
      check('RECHECK: the Ad-by miss is archived to Drive, then PERMANENTLY DELETED', r.deleted,
            JSON.stringify(r.c.calls.map(x => x.op)));
      const ops2 = r.c.calls.map(x => x.op);
      check('RECHECK: ...archive BEFORE delete, and the summary says 1 deleted, 0 held',
            ops2.indexOf('driveCreateFile') !== -1 && ops2.indexOf('driveCreateFile') < ops2.indexOf('batchDelete') &&
            r.logs.some(l => /1 newly-matching.*1 deleted.*0 held/.test(l)), JSON.stringify({ ops: ops2, logs: r.logs }));
    }
    // v6.123.0: the 2026-12-27 Trade Signal Watch miss, on the path it takes: in the inbox,
    // SpamChecked, one message. Real HTML, scrubbed.
    {
      const fsx = require('fs'), pathx = require('path');
      const eml = fsx.readFileSync(pathx.join(__dirname, 'spam_examples',
                  'The dollar reset happened in secret - Trade Signal Watch.eml'), 'utf8');
      const hx = (n) => (eml.match(new RegExp('^' + n + ': (.*)$', 'mi')) || [])[1];
      const plain = 'Trade Signal Watch is a digital publication produced by Immersion Technologies LLC, covering insights';
      const mkTsw = (id, brand) => {
        const swap = (t) => brand ? t.split('tradesignalwatch.com').join(brand) : t;
        const x = phishMessage(id);
        x.getFrom = () => swap(hx('From')); x.getSubject = () => hx('Subject');
        x.getRawContent = () => swap(eml); x.getPlainBody = () => plain; x.getBody = () => '<p>' + plain + '</p>';
        x.isUnread = () => true; x.isStarred = () => false;
        return x;
      };
      const ruleOf = (m) => { const c = makeCtx(); const v = c.analyzeMessage(m); return v.isSpam && c.getRuleFromSignals(v.signals).rule; };
      check('Trade Signal Watch is spam under Rule 12', ruleOf(mkTsw('mTSW')) === 'Rule 12', String(ruleOf(mkTsw('mTSW'))));
      check('...and under Rule 13 when the same operator moves to an unlisted brand',
            ruleOf(mkTsw('mTSW2', 'pretendbrief.example')) === 'Rule 13', String(ruleOf(mkTsw('mTSW2', 'pretendbrief.example'))));
      const r = recheck([mkTsw('mTSWRC')], { SPAM_LOG_FOLDER_ID: 'folder123' });
      const ops = r.c.calls.map(x => x.op);
      check('RECHECK: Trade Signal Watch is archived to Drive, then PERMANENTLY DELETED',
            r.deleted && ops.indexOf('driveCreateFile') !== -1 && ops.indexOf('driveCreateFile') < ops.indexOf('batchDelete'),
            JSON.stringify(ops));
    }
    {
      // Panel (v6.84.0): only messages[0] is judged, so in a longer thread a later
      // message may be the user's own reply. Held, never deleted.
      const reply = phishMessage('mRC11reply');
      reply.getFrom = () => 'Geoff Freedman <geoff.c.freedman@gmail.com>';
      reply.getSubject = () => 'Re: ' + autocamp.subject;
      const r = recheck([mkAuto('mRC11multi'), reply], { SPAM_LOG_FOLDER_ID: 'folder123' });
      check('RECHECK: a Rule 11 match in a MULTI-message thread is NOT deleted (a later message may be the owner\'s reply)',
            !r.deleted, JSON.stringify(r.c.calls.map(x => x.op)));
      check('RECHECK: ...it is held instead (archived out of the inbox, SuspectedSpam)',
            r.archivedOut && r.th.__labels.indexOf('SuspectedSpam') !== -1, JSON.stringify(r.th.__labels));
      check('RECHECK: ...and the summary says 0 deleted, 1 held',
            r.logs.some(l => /1 newly-matching.*0 deleted.*1 held/.test(l)), JSON.stringify(r.logs));
    }
    {
      const r = recheck([blacklistMessage('mRC1')], { SPAM_LOG_FOLDER_ID: 'folder123' });
      check('RECHECK: a Rule 1 match is archived to Drive FIRST, then deleted (v6.88.0)',
            r.deleted && r.c.calls.map(x => x.op).join() === 'driveCreateFile,modify,batchDelete',
            JSON.stringify({ calls: r.c.calls.map(x => x.op), labels: r.th.__labels }));
      // Archive gate: with no Drive folder there is no copy, so it must be held, not deleted.
      const noArc = recheck([blacklistMessage('mRC1noarc')], {});
      check('RECHECK: ...and with NO Drive archive a Rule 1 match is held, never deleted',
            !noArc.deleted && noArc.th.__labels.indexOf('SuspectedSpam') !== -1,
            JSON.stringify({ calls: noArc.c.calls.map(x => x.op), labels: noArc.th.__labels }));
      // A reply in the thread is evidence the owner engaged with it: held.
      const rep = phishMessage('mRC1reply');
      rep.getFrom = () => 'Geoff Freedman <geoff.c.freedman@gmail.com>';
      const multi = recheck([blacklistMessage('mRC1multi'), rep], { SPAM_LOG_FOLDER_ID: 'folder123' });
      check('RECHECK: ...and a Rule 1 match in a MULTI-message thread is held, never deleted',
            !multi.deleted, JSON.stringify(multi.c.calls.map(x => x.op)));
    }
  }
  // v6.89.0: HELD mail (SuspectedSpam, out of the inbox) that now matches a delete rule.
  {
    const held = (msgs, props, pre) => {
      const c = makeCtx({ props: props });
      const th = fakeThread(msgs, c.calls);
      // a real held thread carries the script's own labels; `pre` adds more
      (pre || ['SuspectedSpam', 'SpamChecked']).forEach(n => th.__labels.push(n));
      const realFolder = c.DriveApp.getFolderById;
      c.DriveApp.getFolderById = (id) => {
        const f = realFolder(id), cf = f.createFile;
        f.createFile = function() { c.calls.push({ op: 'driveCreateFile' }); return cf.apply(this, arguments); };
        return f;
      };
      const queries = [];
      c.GmailApp.search = (q) => { queries.push(q); return [th]; };
      c.GmailApp.getMessagesForThreads = () => [msgs];
      const logs = [];
      c.logInfo = (l) => logs.push(String(l));
      c.recheckHeldMail();
      return { c, th, logs, queries, ops: c.calls.map(x => x.op),
               deleted: c.calls.some(x => x.op === 'batchDelete') };
    };
    const A = { SPAM_LOG_FOLDER_ID: 'folder123' };
    const r = held([blacklistMessage('mH1')], A);
    check('HELD: a held Rule 1 match is archived to Drive FIRST, then deleted',
          r.deleted && r.ops.indexOf('driveCreateFile') !== -1 &&
          r.ops.indexOf('driveCreateFile') < r.ops.indexOf('batchDelete'), JSON.stringify(r.ops));
    check('HELD: the query reads SuspectedSpam threads OUT of the inbox, trash and spam, 2 days',
          r.queries.length === 1 && /label:SuspectedSpam/.test(r.queries[0]) && /-in:inbox/.test(r.queries[0]) &&
          /-in:trash/.test(r.queries[0]) && /-in:spam/.test(r.queries[0]) && /newer_than:2d/.test(r.queries[0]),
          JSON.stringify(r.queries));
    const noArc = held([blacklistMessage('mH2')], {});
    check('HELD: with NO Drive folder configured the pass stands down: nothing deleted, NOTHING written or logged',
          !noArc.deleted && noArc.ops.length === 0, JSON.stringify(noArc.ops));
    const starMsg = blacklistMessage('mH2star'); starMsg.isStarred = () => true;
    const star = held([starMsg], A);
    check('HELD: a STARRED held thread is never deleted and nothing is written to it',
          !star.deleted && star.ops.length === 0, JSON.stringify(star.ops));
    const userLab = held([blacklistMessage('mH2lab')], A, ['SuspectedSpam', 'SpamChecked', 'Taxes 2026']);
    check('HELD: a thread carrying a label the USER applied is never deleted and nothing is written',
          !userLab.deleted && userLab.ops.length === 0, JSON.stringify(userLab.ops));
    const scriptOnly = held([blacklistMessage('mH2ok')], A, ['SuspectedSpam', 'SpamChecked', 'Phishing', 'SpamDetectorPurge']);
    check('HELD: the detector\'s OWN labels do not count as user labels (still deleted)',
          scriptOnly.deleted, JSON.stringify(scriptOnly.ops));
    const rep = phishMessage('mH3reply');
    rep.getFrom = () => 'Geoff Freedman <geoff.c.freedman@gmail.com>';
    const multi = held([blacklistMessage('mH3'), rep], A);
    check('HELD: a multi-message thread is never deleted, and nothing is written to it',
          !multi.deleted && multi.ops.length === 0, JSON.stringify(multi.ops));
    const phish = held([phishMessage('mH4')], A);
    check('HELD: a rule outside RECHECK_DELETE_RULES (Rule 7, quarantine) is left alone, no writes',
          !phish.deleted && phish.ops.length === 0, JSON.stringify(phish.ops));
    const cleanMsg = blacklistMessage('mH5');
    cleanMsg.getFrom = () => 'Alice <alice@example.org>';
    cleanMsg.getSubject = () => 'Lunch on Thursday?';
    cleanMsg.getRawContent = () => '\r\nbody';
    const clean = held([cleanMsg], A);
    check('HELD: a held thread that no longer scores as spam is left alone, no writes',
          !clean.deleted && clean.ops.length === 0, JSON.stringify(clean.ops));
  }
  const MILLRAW = 'Reply-To: support@trendwatcherslab.com\r\n\r\nhi';
  const PAID = 'This is a paid advertisement. ' + HEAD + ' ' + CRED3;
  check('relay shape: paid-ad wording fires with the real sender shape',
        fires(Object.assign({ raw: MILLRAW }, T(PAID))));
  check('relay shape: the same body without a Reply-To does not fire', !fires(T(PAID)));
  check('relay shape: the same body from an ordinary sender does not fire',
        !fires(Object.assign({ from: 'Jane <jane@morningdigest.com>',
                               raw: 'Reply-To: jane@morningdigest.com\r\n\r\nhi' }, T(PAID))));
  check('relay shape: Reply-To on the sender\'s own domain does not fire',
        !fires(Object.assign({ raw: 'Reply-To: x@email.cyberimpact.com\r\n\r\nhi' }, T(PAID))));
  check('relay shape: suffix without the dot boundary does not fire',
        !fires(Object.assign({ from: 'L <xtrendwatcherslab.com@email.cyberimpact.com>', raw: MILLRAW }, T(PAID))));
  check('relay shape: a Reply-To only in the BODY does not count',
        !fires(Object.assign({ raw: 'Subject: x\r\n\r\nReply-To: support@trendwatcherslab.com' }, T(PAID))));
  // The review's editorial shapes: two labelled ad blocks used to satisfy the
  // draft "disclaimer twice" branch; neither shape accepts them.
  check('REVIEW: two labelled ad blocks in an editorial digest do not fire',
        !fires(T('This is an ad. This is an ad. ' + HEAD + ' ' + CRED3)));
  check('REVIEW: two labelled ad blocks do not fire even from the relay sender WITHOUT its Reply-To',
        !fires(T('This is an advertisement. This is an advertisement. ' + HEAD + ' ' + CRED3)));
  check('REVIEW: "this is an ad hoc group" x2 is not a pair of disclaimers',
        !fires(Object.assign({ raw: MILLRAW }, T('This is an ad hoc group. This is an ad hoc thing. ' + HEAD + ' ' + CRED3))));
  check('REVIEW: HTML entities cannot hide the credit (sponsored&nbsp;by, &#160;)',
        fires(T(DISC + ' ' + ADV + ' Sponsored&nbsp;Content Sponsored&#160;by A. Sponsored&nbsp;by B.')));
  check('REVIEW: zero-width characters inside words are stripped',
        fires(T(DISC + ' ' + ADV + ' S\u200bponsored Content Spon\u200bsored by A. Sponsored by B.')));
  check('REVIEW: thin, narrow and ideographic spaces are collapsed',
        fires(T(DISC + ' ' + ADV + ' Sponsored\u2009Content Sponsored\u202fby A. Sponsored\u3000by B.')));

  // ── Round 2 of the panel (v6.83.0) ──────────────────────────────────────
  const relayFires = (body, o) => fires(Object.assign({ raw: MILLRAW }, T(body), o || {}));
  check('R2: the short disclaimer "this is an ad." fires on the relay shape', relayFires('This is an ad. ' + HEAD + ' ' + CRED3));
  for (const bad of ['This is an ad-free edition.', 'This is an ad blocker tip.', 'This is an ad-supported site.',
                     'This is an advertisement-free issue.', 'This is an advertisement blocker.', 'This is an ad hoc group.']) {
    check('R2: "' + bad + '" is not a disclaimer (a brand tenant with the relay shape is NOT deleted)',
          !relayFires(bad + ' ' + HEAD + ' ' + CRED3));
  }
  check('R2: the relay shape needs THREE credits (two is not enough)',
        !relayFires('This is a paid advertisement. ' + HEAD + ' ' + CRED));
  check('R2: the strict shape still needs only TWO credits', fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' ' + CRED)));
  check('R2: hyphens, incl. U+2011, stand for the space',
        relayFires('This is a paid advertisement. Sponsored-Content Sponsored-by A. Sponsored\u2011by B. Sponsored\u2011by C.'));
  check('R2: a Cyrillic o in "sponsored" is folded', fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' Sp\u043ensored by A. Sp\u043ensored by B.')));
  check('R2: full-width letters are folded (NFKC)',
        fires(T(DISC + ' ' + ADV + ' \uff33ponsored Content \uff33ponsored by A. \uff33ponsored by B.')));
  check('R2: a tag INSIDE a word is glued back in the tags-deleted view',
        fires({ plain: 'hello', html: '<p>This is an adver<span></span>tisement.</p><p>' + ADV + '</p><b>Sponsored Con<i></i>tent</b>' +
                '<i>Spon<b></b>sored by A</i><i>Sponsored by B</i>' }));
  check('R2: normalizeAdText maps every table letter to its ASCII twin',
        ctx.normalizeAdText('\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u03bf\u03bd\u03b9\u03c1') === 'aeopcxyijsdovip');
  check('R2: the fold table is two equal-length strings',
        vm.runInContext('AD_CONFUSABLES_FROM.length === AD_CONFUSABLES_TO.length && AD_CONFUSABLES_TO.length === 15', ctx));
  check('R2: NFKC expansion is re-capped (U+FDFA x 20000 stays bounded)',
        ctx.normalizeAdText('\ufdfa'.repeat(20000)).length <= vm.runInContext('LIMITS.maxRawScanChars', ctx));
  // Reply-To oddities (Microsoft advisory): both languages take the FIRST address
  // of the FIRST header; a list, a duplicate header and a non-ASCII host never
  // widen the gate. The Python suite asserts the same table.
  const rt = (hdrs) => relayFires('This is a paid advertisement. ' + HEAD + ' ' + CRED3,
                                  { raw: hdrs + '\r\n\r\nhi' });
  check('R2 Reply-To: a list whose first address is the brand fires', rt('Reply-To: support@trendwatcherslab.com, other@x.org'));
  check('R2 Reply-To: a list whose first address is NOT the brand does not fire', !rt('Reply-To: other@x.org, support@trendwatcherslab.com'));
  check('R2 Reply-To: a duplicate header uses the first', !rt('Reply-To: a@x.org\r\nReply-To: support@trendwatcherslab.com'));
  check('R2 Reply-To: a non-ASCII host never matches the ASCII local part', !rt('Reply-To: support@trendwatcherslab.c\u00f6m'));
  check('R2 Reply-To: a folded header is unfolded', rt('Reply-To: support@trendwatcherslab.com,\r\n other@x.org'));

  // v6.85.0: the "Ad by" credit label, STRICT only (the 2026-10-26 miss).
  const ADBY = 'Ad by A. Ad by B.';
  check('strict shape: "Ad by" credits fire (disclaimer + advertiser sentence + heading + 2 credits)',
        fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' ' + ADBY)));
  check('strict shape: one "Ad by" credit does not fire',
        !fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' Ad by A.')));
  check('RELAY keeps the tight label: three "Ad by" credits on a relay sender with no sentence do NOT fire',
        !relayFires(DISC + ' ' + HEAD + ' Ad by A. Ad by B. Ad by C.'));
  check('...while three "Sponsored by" credits on the same relay sender still fire',
        relayFires(DISC + ' ' + HEAD + ' ' + CRED + ' Sponsored by C.'));
  check('a digit before "ad by" ("1ad by") is not a credit',
        !fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' 1ad by A. 2ad by B.')));
  check('word-internal "ad by" ("bad by", "head by", "read by") is not a credit',
        !fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' Bad by A. Head by B. Read by C.')));
  check('"promoted by" is not a credit label (ordinary English)',
        !fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' Promoted by A. Promoted by B.')));
  check('case, double space and hyphen in the "ad by" label still count',
        fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' AD  BY A. ad-by B.')));

  // Linear on sender-controlled text: 100 KB of the phrases and of whitespace.
  const t0 = Date.now();
  fires(T(('sponsored by ').repeat(8000)));
  fires(T(DISC + ' ' + ADV + ' ' + HEAD + ' ' + ' \t'.repeat(50000) + 'x'));
  fires({ plain: '', html: '<b>'.repeat(30000) + DISC });
  check('100 KB bodies are bounded (< 1 s)', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');

  const alone = { clickbaitCount: 0, sponsoredAdTemplate: true };
  check('sponsoredAdTemplate alone is an inbox conviction under Rule 11',
        ctx.makeVerdict(alone) === true &&
        ctx.getRuleFromSignals(alone).rule === 'Rule 11',
        ctx.getRuleFromSignals(alone).rule);
  check('Rule 11 yields to an earlier rule (bulk + blacklisted is still Rule 1)',
        ctx.getRuleFromSignals({ clickbaitCount: 0, bulkEmailService: true,
                                 blacklistedSender: true, sponsoredAdTemplate: true }).rule === 'Rule 1');
  check('sponsoredAdTemplate alone corroborates a Gmail spam verdict',
        ctx.hasCorroboratingSignal(alone) === true);
  check('SPONSORED_AD_TEMPLATE appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('SPONSORED_AD_TEMPLATE') !== -1);
  check('sponsored-ad-template appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('sponsored-ad-template') !== -1);
}

console.log('\n=== Signal 15 / Rule 12: blacklisted brand behind an ESP relay (v6.86.0) ===');
{
  const ctx = makeCtx();
  const MILL = 'Trend Watchers Lab <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>';
  const rmsg = (o) => {
    const m = phishMessage('mR15');
    m.getFrom = () => o.from === undefined ? MILL : o.from;
    m.getSubject = () => 'Your free report is ready';
    m.getRawContent = () => (o.reply === undefined ? '' : o.reply + '\r\n') + '\r\nhi';
    m.getPlainBody = () => 'hello';
    m.getBody = () => '<p>hello</p>';
    return m;
  };
  const rfires = (o, c) => (c || ctx).collectSignals(rmsg(o)).blacklistedRelayIdentity === true;
  const RT = 'Reply-To: support@trendwatcherslab.com';

  check('the mill (relay mailbox + Reply-To on its brand) fires Signal 15', rfires({ reply: RT }));
  // Wording independence: the real reason for this signal.
  {
    const fx = require('fs').readFileSync(require('path').join(__dirname, 'spam_examples',
               'Relay mill mail with an unrelated template.eml'), 'utf8');
    const cut = fx.search(/\r?\n\r?\n/);
    const h = (n) => (fx.slice(0, cut).match(new RegExp('^' + n + ': (.*)$', 'mi')) || [])[1];
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = phishMessage('mR15fx');
    m.getFrom = () => h('From'); m.getSubject = () => h('Subject');
    m.getRawContent = () => fx; m.getPlainBody = () => fx.slice(cut).trim(); m.getBody = () => '<p>x</p>';
    const v = c.analyzeMessage(m);
    check('a mill message with NO template wording is convicted by Rule 12 alone (wording-independent)',
          v.isSpam === true && c.getRuleFromSignals(v.signals).rule === 'Rule 12' &&
          v.signals.sponsoredAdTemplate === false, JSON.stringify({ s: v.isSpam, r: c.getRuleFromSignals(v.signals).rule }));
    c.disposeDetectedMessage(m, fakeThread([m], c.calls), v.signals, true);
    check('Rule 12 PERMANENTLY DELETES on the live path (like Rule 1), behind the archive',
          c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c.calls.map(x => x.op)));
    const c2 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m2 = phishMessage('mR15fx2');
    m2.getFrom = () => h('From'); m2.getSubject = () => h('Subject');
    m2.getRawContent = () => fx; m2.getPlainBody = () => fx.slice(cut).trim(); m2.getBody = () => '<p>x</p>';
    c2.disposeDetectedMessage(m2, fakeThread([m2], c2.calls), c2.analyzeMessage(m2).signals, false);
    check('Rule 12 with NO Drive archive is quarantined, never deleted (the archive gate)',
          !c2.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c2.calls.map(x => x.op)));
    // RECHECK: held, not deleted (RECHECK_DELETE_RULES is Rule 11 only).
    const c3 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const realFolder3 = c3.DriveApp.getFolderById;   // record Drive writes in the SAME ordered log
    c3.DriveApp.getFolderById = (id) => {
      const f = realFolder3(id), cf = f.createFile;
      f.createFile = function() { c3.calls.push({ op: 'driveCreateFile' }); return cf.apply(this, arguments); };
      return f;
    };
    const m3 = phishMessage('mR15fx3');
    m3.getFrom = () => h('From'); m3.getSubject = () => h('Subject');
    m3.getRawContent = () => fx; m3.getPlainBody = () => fx.slice(cut).trim(); m3.getBody = () => '<p>x</p>';
    const th3 = fakeThread([m3], c3.calls);
    c3.GmailApp.search = () => [th3]; c3.GmailApp.getMessagesForThreads = () => [[m3]];
    c3.recheckRecentSpamChecked(true);
    // ...but only single-message threads, and only behind the archive gate.
    const c4 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m4a = phishMessage('mR15fx4a'), m4b = phishMessage('mR15fx4b');
    [m4a, m4b].forEach(x => { x.getFrom = () => h('From'); x.getSubject = () => h('Subject');
      x.getRawContent = () => fx; x.getPlainBody = () => fx.slice(cut).trim(); x.getBody = () => '<p>x</p>'; });
    const th4 = fakeThread([m4a, m4b], c4.calls);
    c4.GmailApp.search = () => [th4]; c4.GmailApp.getMessagesForThreads = () => [[m4a, m4b]];
    c4.recheckRecentSpamChecked(true);
    check('a Rule 12 match in a thread with MORE than one message is HELD, never deleted',
          !c4.calls.some(x => x.op === 'batchDelete') && th4.__labels.indexOf('SuspectedSpam') !== -1,
          JSON.stringify({ ops: c4.calls.map(x => x.op), labels: th4.__labels }));
    const c5 = makeCtx({ props: {} });   // no SPAM_LOG_FOLDER_ID: no Drive archive
    const m5 = phishMessage('mR15fx5');
    m5.getFrom = () => h('From'); m5.getSubject = () => h('Subject');
    m5.getRawContent = () => fx; m5.getPlainBody = () => fx.slice(cut).trim(); m5.getBody = () => '<p>x</p>';
    const th5 = fakeThread([m5], c5.calls);
    c5.GmailApp.search = () => [th5]; c5.GmailApp.getMessagesForThreads = () => [[m5]];
    c5.recheckRecentSpamChecked(true);
    check('a Rule 12 match with NO Drive archive is held on the recheck, not deleted (the archive gate)',
          !c5.calls.some(x => x.op === 'batchDelete') && th5.__labels.indexOf('SuspectedSpam') !== -1,
          JSON.stringify({ ops: c5.calls.map(x => x.op), labels: th5.__labels }));
    const ops3 = c3.calls.map(x => x.op);
    check('the post-deploy RECHECK archives a Rule 12 match to Drive, then DELETES it (mill mail already in the inbox is removed)',
          c3.calls.some(x => x.op === 'batchDelete') && ops3.indexOf('driveCreateFile') !== -1 &&
          ops3.indexOf('driveCreateFile') < ops3.indexOf('batchDelete'), JSON.stringify(ops3));
  }

  // Each guard closes a reproduced false positive.
  check('no Reply-To: not relay-shaped, does not fire', !rfires({}));
  check('Reply-To on an unrelated host does not fire', !rfires({ reply: 'Reply-To: support@other.org' }));
  check('a colleague on Gmail with Reply-To on the listed domain does NOT fire (A2\'s false positive)',
        !rfires({ from: 'Pat <pat@gmail.com>', reply: RT }));
  check('a mailing list / friend forwarding a mill mail (their own From) does NOT fire',
        !rfires({ from: 'A Friend <friend@example.org>', reply: RT }));
  check('the mill sending from its OWN domain is not relay-shaped (Signal 1b + bulk handles that)',
        !rfires({ from: 'x <x@trendwatcherslab.com>', reply: RT }));
  // False positives the attacker review reproduced: dotless entries have host-SUBSTRING semantics.
  check('a dotless shipped entry ("financebuzz") does NOT match an unrelated relay tenant (financebuzzfans.org)',
        !rfires({ from: 'A <news.financebuzzfans.org@relay.esp.com>', reply: 'Reply-To: hi@financebuzzfans.org' }));
  check('...nor "investorplace" inside realinvestorplace.co.uk on the mill\'s own ESP',
        !rfires({ from: 'Z <realinvestorplace.co.uk@email.cyberimpact.com>', reply: 'Reply-To: info@realinvestorplace.co.uk' }));
  {
    const c = makeCtx();
    c.addToBlacklist('news');
    check('a USER-ADDED dotless entry ("news") does not fire either',
          !rfires({ from: 'A <news.example.org@e.esp.com>', reply: 'Reply-To: a@news.example.org' }, c));
    const c2 = makeCtx();
    c2.addToBlacklist('a@b.com');   // has a dot AND an '@': only the '@' rule can stop it
    check('an address-fragment entry ("a@b.com") does not fire',
          !rfires({ from: 'A <b.com@e.esp.com>', reply: 'Reply-To: a@b.com' }, c2));
  }
  check('the mailbox must END WITH ".<host>": "xtrendwatcherslab.com" (no dot boundary) does not fire',
        !rfires({ from: 'X <xtrendwatcherslab.com@email.cyberimpact.com>', reply: RT }));
  check('a mailbox that embeds its OWN sending domain is not "behind a relay" (Signal 1b\'s territory)',
        !rfires({ from: 'x <x.trendwatcherslab.com@trendwatcherslab.com>', reply: RT }));
  check('an unlisted ESP tenant with the same shape does NOT fire',
        !rfires({ from: 'Local News <localnews.ca@email.cyberimpact.com>', reply: 'Reply-To: info@localnews.ca' }));
  check('a look-alike host ("nottrendwatcherslab.com") does not match the entry',
        !rfires({ from: 'x <a.nottrendwatcherslab.com@email.cyberimpact.com>', reply: 'Reply-To: help@nottrendwatcherslab.com' }));
  check('mailbox that does not embed the Reply-To host does not fire',
        !rfires({ from: 'Someone <someone@email.cyberimpact.com>', reply: RT }));
  check('a subdomain tenant of the listed brand fires (suffix match, intended)',
        rfires({ from: 'x <ivy.help.trendwatcherslab.com@email.cyberimpact.com>', reply: 'Reply-To: help@help.trendwatcherslab.com' }));
  // Evasions closed here:
  check('a decoy Reply-To address listed FIRST does not hide the real one',
        rfires({ reply: 'Reply-To: a@decoy.com, support@trendwatcherslab.com' }));
  check('a trailing dot on the Reply-To host is stripped',
        rfires({ reply: 'Reply-To: support@trendwatcherslab.com.' }));
  check('header name and addresses are case-insensitive',
        rfires({ from: 'X <Ivy.Hart.TrendWatchersLab.com@Email.Cyberimpact.com>', reply: 'REPLY-TO: Support@TrendWatchersLab.COM' }));
  check('11+ decoy Reply-To addresses before the brand do not hide it (no count cap)',
        rfires({ reply: 'Reply-To: ' + 'a@b.c, '.repeat(12) + 'support@trendwatcherslab.com' }));
  check('a zero-width space after the host does not hide it',
        rfires({ reply: 'Reply-To: support@trendwatcherslab.com\u200b' }));
  // Known gaps, pinned so they cannot be "fixed" or forgotten by accident:
  check('KNOWN GAP: "Reply-To :" (whitespace before the colon) is not read; getRawHeader is shared with Delivered-To',
        !rfires({ reply: 'Reply-To : support@trendwatcherslab.com' }));
  check('KNOWN GAP: a From mailbox that stops embedding the brand host escapes',
        !rfires({ from: 'Cole <cole@email.cyberimpact.com>', reply: RT }));
  check('KNOWN GAP: a Reply-To on a subdomain while the mailbox embeds the PARENT escapes',
        !rfires({ from: 'x <a.trendwatcherslab.com@email.cyberimpact.com>', reply: 'Reply-To: s@help.trendwatcherslab.com' }));
  check('KNOWN GAP: dropping Reply-To hides it (it needs the header)', !rfires({}));
  check('KNOWN GAP: a SECOND Reply-To header line is not read (getRawHeader takes the first)',
        !rfires({ reply: 'Reply-To: a@decoy.com\r\nReply-To: support@trendwatcherslab.com' }));
  check('KNOWN GAP: a display name past getRawHeader\'s 200-char cap truncates the address',
        !rfires({ reply: 'Reply-To: "' + 'a'.repeat(190) + '" <support@trendwatcherslab.com>' }));
  // The answer to a NEW brand is data, not code: a user-added entry works with no deploy.
  {
    const c = makeCtx();
    c.addToBlacklist('newmill.example');
    check('a user-added blacklist entry (no deploy) makes a new brand behind the relay fire',
          rfires({ from: 'X <ivy.newmill.example@email.cyberimpact.com>', reply: 'Reply-To: help@newmill.example' }, c));
    check('...and before the entry is added the same message does not',
          !rfires({ from: 'X <ivy.newmill.example@email.cyberimpact.com>', reply: 'Reply-To: help@newmill.example' }));
  }
  const t0 = Date.now();
  rfires({ reply: 'Reply-To: ' + 'a@b.c, '.repeat(15000) });
  check('a 100 KB Reply-To header is bounded (< 1 s)', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');

  const alone = { clickbaitCount: 0, blacklistedRelayIdentity: true };
  check('blacklistedRelayIdentity alone is an inbox conviction under Rule 12',
        ctx.makeVerdict(alone) === true && ctx.getRuleFromSignals(alone).rule === 'Rule 12',
        ctx.getRuleFromSignals(alone).rule);
  check('Rule 1 wins when bulk + blacklisted sender also hold (same disposition)',
        ctx.getRuleFromSignals({ clickbaitCount: 0, bulkEmailService: true, blacklistedSender: true,
                                 blacklistedRelayIdentity: true }).rule === 'Rule 1');
  check('Rule 11 wins over Rule 12 when both hold',
        ctx.getRuleFromSignals({ clickbaitCount: 0, sponsoredAdTemplate: true,
                                 blacklistedRelayIdentity: true }).rule === 'Rule 11');
  check('blacklistedRelayIdentity corroborates a Gmail spam verdict', ctx.hasCorroboratingSignal(alone) === true);
  check('BLACKLISTED_RELAY_IDENTITY appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('BLACKLISTED_RELAY_IDENTITY') !== -1);
  check('blacklisted-relay-identity appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('blacklisted-relay-identity') !== -1);
  check('trendwatcherslab.com is on the shipped blacklist',
        vm.runInContext("DEFAULT_DOMAINS.suspicious.indexOf('trendwatcherslab.com') !== -1", ctx));
}

console.log('\n=== Signal 16 / Rule 13: known mill footer address on bulk-marked mail (v6.98.0) ===');
{
  const fs = require('fs'), path = require('path');
  // A fixed footer in the exact shape the real fixture prints (the Python suite asserts
  // the real Macro View fixture fires, so this block need not parse MIME).
  const mill = 'This is an advertisement.\nIf you no longer wish to receive promotional messages, ' +
    'write to: 5005 Lyndon B. Johnson Fwy. Suite 350 Dallas, TX 75244\n';
  // A FRESH brand: not blacklisted, so Signal 15 / Rule 12 cannot fire. Only the address can.
  const FRESH = 'Fresh Brand News <daily.fresh.freshbrandnews.example@email.cyberimpact.com>';
  const LU = 'List-Unsubscribe: <mailto:u@example.com>\r\n';
  const mk = (o, id) => {
    const m = phishMessage(id || 'mR16');
    m.getFrom = () => FRESH;
    m.getSubject = () => 'Your weekly market note';
    m.getRawContent = () => (o.lu === false ? '' : LU) + 'Reply-To: support@freshbrandnews.example\r\n\r\n' + (o.body === undefined ? mill : o.body);
    m.getPlainBody = () => (o.body === undefined ? mill : o.body);
    m.getBody = () => '<p>x</p>';
    m.isUnread = () => true; m.isStarred = () => false;
    return m;
  };
  const fires = (o, c) => (c || makeCtx()).collectSignals(mk(o)).millFooterAddress === true;

  check('a fresh, unlisted brand carrying the mill address + List-Unsubscribe fires Signal 16', fires({}));
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const v = c.analyzeMessage(mk({}));
    check('...and is named Rule 13, with Rule 12 and Rule 11 silent (wording- and brand-independent)',
          v.isSpam === true && c.getRuleFromSignals(v.signals).rule === 'Rule 13' &&
          v.signals.blacklistedRelayIdentity === false && v.signals.sponsoredAdTemplate === false,
          JSON.stringify({ s: v.isSpam, r: c.getRuleFromSignals(v.signals).rule }));
    const errs = [];
    c.logError = (x) => errs.push(String(x));
    const m = mk({}, 'mR16d');
    c.disposeDetectedMessage(m, fakeThread([m], c.calls), v.signals, true);
    check('Rule 13 PERMANENTLY DELETES behind the Drive archive (v6.100.0)',
          c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c.calls.map(x => x.op)));
    check('Rule 13 is a KNOWN rule (no "Unidentified rule" error)',
          !errs.some(e => /Unidentified rule/.test(e)), errs.join(' | '));
    // The archive gate: no Drive copy, no delete. The message is quarantined instead.
    const c2 = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m2 = mk({}, 'mR16e');
    c2.disposeDetectedMessage(m2, fakeThread([m2], c2.calls), c2.analyzeMessage(m2).signals, false);
    check('Rule 13 with NO Drive archive is quarantined, never deleted (the archive gate)',
          !c2.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c2.calls.map(x => x.op)));
  }
  check('without a List-Unsubscribe header it does not fire (a person forwarding has none)', !fires({ lu: false }));
  check('a forwarded copy (marker, then the mill text) does not fire',
        !fires({ body: 'is this a scam?\n\n---------- Forwarded message ---------\n' + mill }));
  check('an "Original Message" quote does not fire',
        !fires({ body: 'thanks\n\n-----Original Message-----\n' + mill }));
  check('an "On ... wrote:" reply quote does not fire',
        !fires({ body: 'no idea\n\nOn Tue, Nov 3, 2026 at 9:00 AM Someone <s@x.example> wrote:\n' + mill }));
  check('">"-quoted lines do not fire',
        !fires({ body: mill.split('\n').map(l => '> ' + l).join('\n') }));
  check('text the sender wrote BEFORE a forward marker still counts',
        fires({ body: mill + '\n\n---------- Forwarded message ---------\nhi' }));
  check('the address without the mill text around it, in sender text, fires (the signal is the address)',
        fires({ body: 'unsub: 5005 Lyndon B. Johnson Fwy. Suite 350, Dallas TX' }));
  check('a number glued before the street number is a different address (word boundary)',
        !fires({ body: '15005 Lyndon B. Johnson Fwy Dallas' }));
  check('another suite in the same tower does not fire (the needle carries the mill suite)',
        !fires({ body: 'Lakeshore Tax Partners, 5005 Lyndon B. Johnson Fwy, Suite 1200, Dallas, TX 75244' }));
  check('an Outlook-style quoted reply (From:/Sent: header block, no ">") does not fire',
        !fires({ body: 'no idea what this is\n\nFrom: Someone <s@x.example>\nSent: Tuesday, November 3, 2026 9:00 AM\nTo: me\nSubject: fwd\n\n' + mill }));
  check('a "From:" line NOT followed by Sent:/Date: is ordinary text and does not cut the scan',
        fires({ body: 'From: our office\nQuestions?\n' + mill }));
  check('the header name is matched case-insensitively and a folded value still counts',
        (() => { const m = mk({}); m.getRawContent = () => 'list-unsubscribe:\r\n <mailto:u@example.com>\r\n\r\nbody'; return makeCtx().collectSignals(m).millFooterAddress === true; })());
  check('List-Unsubscribe-Post alone is not List-Unsubscribe',
        (() => { const m = mk({}); m.getRawContent = () => 'List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody'; return makeCtx().collectSignals(m).millFooterAddress !== true; })());
  check('"List-Unsubscribe:" in the BODY is not a header',
        (() => { const m = mk({}); m.getRawContent = () => 'Subject: x\r\n\r\nList-Unsubscribe: <mailto:u@example.com>'; return makeCtx().collectSignals(m).millFooterAddress !== true; })());
  check('a similar address on a different street does not fire',
        !fires({ body: '5005 Lyndon B. Johnson Blvd, Dallas, TX' }));
  check('empty body does not fire', !fires({ body: '' }));
  // v6.123.0: repeat operators, by the phrase each prints in its footer (FRESH is an unlisted brand).
  [
    'Pretend Brief is a digital publication produced by Immersion\nTechnologies LLC, covering insights',
    'Immersion Technologies LLC\n260 Chapman Rd, Newark, DE 19702, United States',
    'This email was sent by Pretend Brief, a part of Terratrance Technologies, LLC.',
    'Email sent by Finance and Investing Traffic, LLC, owner and operator of Pretend Brief',
    'Pretend Brief is managed by Finance & Investing Traffic (FIT) LLC',
    'Pretend Brief is sending this newsletter on behalf of Platoon Marketing LLC.',
    'part of Stark Media LLC.\nStark Media LLC\n222 Delaware St, Ste 2071, New Castle, DE 19720',
    'Pretend Brief, brought to you by Stark Media LLC. Any reproduction, copying, or redistribution of our content'
  ].forEach(b => check('operator footer fires on an unlisted brand: ' + b.slice(0, 60).replace(/\n/g, ' '), fires({ body: b })));
  [
    ['another tenant of the shared office', 'Newark Dental Partners, 260 Chapman Rd, Newark, DE 19702'],
    ['an unrelated firm naming Immersion', 'We partnered with Immersion Technologies LLC on a VR training lab.'],
    ['a longer company name', 'Produced by Immersion Technologies LLCorp'],
    ['an unrelated Stark Media', 'Photos by Stark Media LLC, Portland.'],
    ['a photographer\'s copyright line', 'Images may not be reproduced without written permission from Stark Media LLC.'],
    ['a podcast network', 'The Portland Food Podcast is part of Stark Media LLC.'],
    ['a training course credit', 'Our new safety course, produced by Immersion Technologies LLC, launches Monday.'],
    ['a client story naming Platoon', 'Our agency of the year is Platoon Marketing LLC.'],
    ['plain finance wording', 'Finance and investing traffic rose 4% in November.']
  ].forEach(([why, b]) => check('operator needle stays silent: ' + why, !fires({ body: b })));
  // Signal 16 (c), v6.102.0: a "Sponsored Content" heading line, then two paid-promo publishers.
  check('(c) a Sponsored Content heading then two publishers fires (the Monevex miss)',
        fires({ body: 'Sponsored Content\n- What is Elon building now?\nParadigm Press\n- I have been waiting 46 years.\nThe Oxford Club' }));
  check('(c) the heading may carry punctuation and odd case ("SPONSORED CONTENT:")',
        fires({ body: '  SPONSORED CONTENT:  \nBrownstone Research\nWeiss Ratings' }));
  check('(c) two publishers WITHOUT the heading do not fire (a news story naming two firms)',
        !fires({ body: 'MarketWise reported lower revenue at Stansberry Research and Brownstone Research.' }));
  check('(c) a disclaimer sentence is not a heading ("may contain sponsored content")',
        !fires({ body: 'This digest may contain sponsored content.\nStansberry Research and Brownstone Research both fell.' }));
  check('(c) a negated disclaimer is not a heading ("No sponsored content appears")',
        !fires({ body: 'No sponsored content appears in this email.\nWeiss Ratings and InvestorPlace disagree.' }));
  check('(c) publishers BEFORE the heading do not count',
        !fires({ body: 'Weiss Ratings and InvestorPlace\nSponsored Content\nA new gadget' }));
  check('(c) ONE publisher after the heading does not fire',
        !fires({ body: 'Sponsored Content\nSponsored by Stansberry Research' }));
  check('(c) the same publisher twice is ONE publisher and does not fire',
        !fires({ body: 'Sponsored Content\nWeiss Ratings\nWeiss Ratings' }));
  check('(c) "Stansberry" alone (a surname) is not a publisher',
        !fires({ body: 'Sponsored Content\nDr. Ann Stansberry on the forces behind the markets' }));
  check('(c) a publisher glued to another word is not that publisher (word boundary)',
        !fires({ body: 'Sponsored Content\ninvestorplaces.example and Paradigm Press' }));
  check('(c) two publishers in a FORWARDED copy do not fire',
        !fires({ body: 'scam?\n\n---------- Forwarded message ---------\nSponsored Content\nParadigm Press\nThe Oxford Club' }));
  check('(c) two publishers without List-Unsubscribe do not fire',
        !fires({ lu: false, body: 'Sponsored Content\nParadigm Press\nThe Oxford Club' }));
  {
    // The owner wants none of these publishers' mail (2026-11-12): their own lists are NOT exempt.
    const m = mk({ body: 'Welcome!\nSponsored Content\nBrownstone Research\nParadigm Press' }, 'mR16own');
    m.getFrom = () => 'The Oxford Club <members@oxfordclub.example>';
    check('(c) a publisher mailing its own list with the block fires (owner: never wanted)',
          makeCtx().collectSignals(m).millFooterAddress === true);
  }
  {
    const t1 = Date.now();
    fires({ body: ('Sponsored\n').repeat(10000) + 'x'.repeat(60000) });
    check('(c) a 100 KB many-line body is scanned in under 1 s', Date.now() - t1 < 1000, (Date.now() - t1) + ' ms');
  }
  const t0 = Date.now();
  fires({ body: ('x'.repeat(80) + '\n').repeat(1500) + mill });
  check('a 120 KB body is scanned in under 1 s', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');
  {
    // Scaling, not an absolute bound: 8x the input must not cost 30x the time.
    const timeIt = (n) => { const t = Date.now(); for (let r = 0; r < 3; r++) makeCtx().stripQuotedAndForwarded(('on ' + 'a '.repeat(50) + '\n').repeat(n)); return Date.now() - t + 1; };
    const small = timeIt(500), big = timeIt(4000);
    check('stripQuotedAndForwarded scales linearly (8x input, <30x time)', big < small * 30, small + ' ms -> ' + big + ' ms');
  }
  // Shared with test_spam_detector.py (STRIP_CORPUS): the JS and Python mirrors must agree.
  for (const [name, input, expected] of [
    ['quoted lines dropped', 'a\n> b\nc', 'a\nc'],
    ['forward marker cuts', 'a\n---------- Forwarded message ---------\nb', 'a'],
    ['On..wrote cuts', 'a\nOn Tue, 3 Nov 2026 at 9:00 Bob <b@x.example> wrote:\nb', 'a'],
    ['U+2028 inside On..wrote matches in BOTH mirrors ([^\\n], not ".")', 'a\nOn Tue\u2028x wrote:\nb', 'a'],
    ['long-s does not fold into "original message"', '---- original me\u017fsage ----\nb', '---- original me\u017fsage ----\nb'],
    ['BOM before ">" counts as whitespace', '\ufeff> q\nk', 'k'],
    ['Outlook From:/Sent: block cuts', 'a\nFrom: x\nSent: y\nb', 'a'],
    ['From: alone is kept', 'a\nFrom: x\nb', 'a\nFrom: x\nb'],
    ['empty', '', '']
  ]) {
    check('stripQuotedAndForwarded corpus: ' + name,
          JSON.stringify(makeCtx().stripQuotedAndForwarded(input)) === JSON.stringify(expected),
          JSON.stringify(makeCtx().stripQuotedAndForwarded(input)));
  }

  const alone = { clickbaitCount: 0, millFooterAddress: true };
  check('millFooterAddress alone is an inbox conviction under Rule 13',
        ctx0().makeVerdict(alone) === true && ctx0().getRuleFromSignals(alone).rule === 'Rule 13');
  check('Rule 12 wins over Rule 13 when both hold',
        ctx0().getRuleFromSignals({ clickbaitCount: 0, blacklistedRelayIdentity: true, millFooterAddress: true }).rule === 'Rule 12');
  check('millFooterAddress corroborates a Gmail spam verdict (it deletes as an inbox conviction)',
        ctx0().hasCorroboratingSignal(alone) === true);
  {
    // End to end: mill mail ALREADY in the inbox when the fix deploys is archived to Drive, then deleted.
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    c.props[c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
    const realFolder = c.DriveApp.getFolderById;
    c.DriveApp.getFolderById = (id) => { const f = realFolder(id), cf = f.createFile;
      f.createFile = function() { c.calls.push({ op: 'driveCreateFile' }); return cf.apply(this, arguments); }; return f; };
    const m = mk({}, 'mR16r'); const th = fakeThread([m], c.calls);
    c.GmailApp.search = () => [th]; c.GmailApp.getMessagesForThreads = () => [[m]];
    c.recheckRecentSpamChecked(true);
    const ops = c.calls.map(x => x.op);
    check('the post-deploy RECHECK archives a Rule 13 match to Drive, then DELETES it',
          ops.indexOf('batchDelete') !== -1 && ops.indexOf('driveCreateFile') !== -1 &&
          ops.indexOf('driveCreateFile') < ops.indexOf('batchDelete'), JSON.stringify(ops));
  }
  {
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    c.props[c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
    const m = mk({}, 'mR16s'); m.isStarred = () => true; const th = fakeThread([m], c.calls);
    c.GmailApp.search = () => [th]; c.GmailApp.getMessagesForThreads = () => [[m]];
    c.recheckRecentSpamChecked(true);
    check('recheck: a STARRED Rule 13 match is held, never deleted', !c.calls.some(x => x.op === 'batchDelete') && th.__labels.indexOf('SuspectedSpam') !== -1,
          JSON.stringify({ ops: c.calls.map(x => x.op), labels: th.__labels }));
  }
  {
    // Rule 13 has the same no-history gate as Rule 14, on every path.
    const KEY = (c) => c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com');
    const run13 = (hist) => { const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
      if (hist === 'known') c.props[KEY(c)] = 'Y:' + Date.now(); if (hist === 'none') c.props[KEY(c)] = 'N:' + Date.now();
      if (hist === 'unknown') vm.runInContext('historyLookups = HISTORY_LOOKUP_BUDGET', c);
      return c.analyzeMessage(mk({}, 'mR16g')); };
    let v = run13('none');
    check('Rule 13: no history with the exact sender address => convicted', v.isSpam === true);
    v = run13('known');
    check('Rule 13: the owner HAS history with that address => not convicted (the gate)', v.isSpam === false && v.signals.millFooterAddress === true);
    v = run13('unknown');
    check('Rule 13: history unknown => not convicted and reported unevaluated (retried)', v.isSpam === false && v.unevaluated === 'error');
    // Spam-folder path
    const sf = (hist) => { const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
      c.props[KEY(c)] = (hist === 'known' ? 'Y:' : 'N:') + Date.now();
      const m = mk({}, 'mR16f'); const t = fakeThread([m], c.calls);
      c.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [t] : []); c.GmailApp.getMessagesForThreads = ts => ts.map(x => x.__messages);
      c.reviewGmailSpam(); return c.calls.some(x => x.op === 'batchDelete'); };
    check('Spam folder: a Rule 13 match from a sender with no history is deleted now', sf('none') === true);
    check('Spam folder: a Rule 13 match from a sender WITH history waits out the grace period', sf('known') === false);
  }
  {
    // Circuit breaker: at most WEAK_RULE_DELETE_CAP Rule 13/14 deletes per execution.
    const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const cap = vm.runInContext('WEAK_RULE_DELETE_CAP', c);
    let deletes = 0, quarantined = 0;
    for (let i = 0; i < cap + 3; i++) {
      const m = mk({}, 'mCAP' + i); const t = fakeThread([m], c.calls);
      const sig = c.collectSignals(m);
      if (c.disposeDetectedMessage(m, t, sig, true)) deletes++; else quarantined++;
    }
    check('delete cap: exactly ' + cap + ' Rule 13 deletes per run, the rest are quarantined (' + deletes + '/' + quarantined + ')',
          deletes === cap && quarantined === 3 && c.calls.filter(x => x.op === 'batchDelete').length === cap);
    const other = blacklistMessage('mCAPR1'); const to = fakeThread([other], c.calls);
    const oSig = c.collectSignals(other);
    check('the cap does not touch the other deleting rules (Rule 1 still deletes after the cap)',
          c.disposeDetectedMessage(other, to, oSig, true) === true);
  }
  check('Rules 13 and 14 are in the recheck delete list, so mill mail already in the inbox is removed',
        vm.runInContext("RECHECK_DELETE_RULES.indexOf('Rule 13') !== -1 && RECHECK_DELETE_RULES.indexOf('Rule 14') !== -1", ctx0()));
  {
    // Rule 13 outranks only Rule 14: every OTHER signal that convicts on its own must outrank it.
    const others = ['blacklistedRelayIdentity', 'sponsoredAdTemplate', 'calendarLure', 'callbackPhishing',
                    'brandMismatchedCta', 'serviceImpersonation', 'emptySubjectWithAttachment'];
    const wrong = others.filter(k => ctx0().getRuleFromSignals(Object.assign({ clickbaitCount: 0, millFooterAddress: true }, { [k]: true })).rule === 'Rule 13');
    check('no standalone-convicting signal is outranked by Rule 13', wrong.length === 0, wrong.join(','));
  }
  check('MILL_FOOTER_ADDRESS appears in the signals CSV', ctx0().buildSignalsCsv(alone).indexOf('MILL_FOOTER_ADDRESS') !== -1);
  check('mill-footer-address appears in the Spam-folder description',
        ctx0().describeSignals(alone).indexOf('mill-footer-address') !== -1);
  check('Rule 13 is in the destructive list and not in the quarantine list',
        /DESTRUCTIVE_RULES = \[[^\]]*Rule 13/.test(fs.readFileSync(path.join(__dirname, '..', 'src', 'Disposition.gs'), 'utf8')) &&
        !/QUARANTINE_RULES = \[[^\]]*Rule 13/.test(fs.readFileSync(path.join(__dirname, '..', 'src', 'Disposition.gs'), 'utf8')));
}
function ctx0() { return ctx0._c || (ctx0._c = makeCtx()); }

console.log('\n=== Signal 17 / Rule 14: finance-pitch score, delete behind the archive, no-history gate (v6.99.0, deletes v6.100.0) ===');
{
  const fs = require('fs'), path = require('path');
  const base = makeCtx();
  // Numeric score parity with the Python mirror is asserted on every fixture in Phase 7
  // (tests/test_spam_detector.py via parity_signals.js, key pitchScoreValue), so it cannot go
  // stale when the table is regenerated. Here: structural properties of the score only.
  check('an empty message scores 0', base.bayesScore(base.bayesTokens('', '', false)) === 0);
  check('the score is deterministic and order-independent',
        base.bayesScore(base.bayesTokens('gold ira llc conditions', 'offer company', true)) ===
        base.bayesScore(base.bayesTokens('company offer', 'conditions llc ira gold', true)));
  {
    // Padding resistance: the table holds POSITIVE weights only, so adding words can never
    // lower a score (a signed table lost 616 -> 317 to five appended words in review).
    const T = vm.runInContext('BAYES_TABLE', base);
    check('every table weight is a positive integer', Object.keys(T).every(k => Number.isInteger(T[k]) && T[k] > 0));
    const spamLeaning = Object.keys(T).sort((a, b) => T[b] - T[a]).slice(0, 30).join(' ');
    const bare = base.bayesScore(base.bayesTokens('x', spamLeaning, true));
    const padded = base.bayesScore(base.bayesTokens('x', spamLeaning + ' receipt attached forwarded invoice lunch tomorrow noon printouts okanagan acme thanks regards meeting agenda ' +
                                                    'the quick brown fox jumps over the lazy dog '.repeat(40), true));
    check('appending 400 ordinary words does not lower the score (' + bare + ' -> ' + padded + ')', padded >= bare);
    const fewer = base.bayesScore(base.bayesTokens('x', spamLeaning.split(' ').slice(0, 10).join(' '), true));
    check('adding spam-leaning words never lowers it either (' + fewer + ' -> ' + bare + ')', bare >= fewer);
  }
  check('inherited names are not table hits ("constructor", "tostring")',
        base.bayesScore(base.bayesTokens('x', 'constructor tostring valueof hasownproperty', false)) === 0);

  // A body made of the table's strongest spam words always clears the bar.
  const pos = vm.runInContext('Object.keys(BAYES_TABLE).filter(k => BAYES_TABLE[k] > 0).sort((a, b) => BAYES_TABLE[b] - BAYES_TABLE[a]).slice(0, 25).join(" ")', base);
  const SPAMMY = 'Weekly note ' + pos;
  const FRESH = 'Fresh Brand <daily.fresh.freshbrandnews.example@email.cyberimpact.com>';
  const mk = (o) => {
    const m = phishMessage('mR17');
    m.getFrom = () => o.from || FRESH;
    m.getSubject = () => 'Your weekly market note';
    m.getRawContent = () => (o.lu === false ? '' : 'List-Unsubscribe: <mailto:u@example.com>\r\n') + '\r\nbody';
    m.getHeader = (n) => (/list-unsubscribe/i.test(n) && o.lu !== false) ? '<mailto:u@example.com>' : '';
    m.getPlainBody = () => o.body === undefined ? SPAMMY : o.body;
    m.getBody = () => '<p>x</p>';
    return m;
  };
  const on = (c) => { vm.runInContext('BAYES_RULE_ENABLED = true', c); return c; };
  const sigFires = (o) => on(makeCtx()).collectSignals(mk(o)).pitchScore === true;
  check('Rule 14 SHIPS ON (BAYES_RULE_ENABLED is true) and the kill switch works',
        vm.runInContext('BAYES_RULE_ENABLED', makeCtx()) === true &&
        (() => { const c = makeCtx(); vm.runInContext('BAYES_RULE_ENABLED = false', c); return c.collectSignals(mk({})).pitchScore === false; })() &&
        makeCtx().collectSignals(mk({})).pitchScore === true);
  check('spam-leaning words + List-Unsubscribe fire Signal 17', sigFires({}));
  check('the same words WITHOUT List-Unsubscribe do not', !sigFires({ lu: false }));
  check('an ordinary note does not', !sigFires({ body: 'Hi, are we still on for lunch tomorrow at noon?' }));
  check('empty body does not', !sigFires({ body: '' }));
  const t0 = Date.now();
  sigFires({ body: ('gold ira '.repeat(20000)) });
  check('a 160 KB body is scored in under 1 s', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');

  // The no-history gate lives in analyzeMessage(): only an answer of exactly "no history" convicts.
  const run = (hist, o) => {
    const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
    const KEY = c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com');
    if (hist === 'known')   c.props[KEY] = 'Y:' + Date.now();
    if (hist === 'none')    c.props[KEY] = 'N:' + Date.now();
    // The shared ESP's own domain being "known" must NOT switch the rule off for a mill on it.
    if (hist === 'none' || hist === 'known') c.props['HIST_email.cyberimpact.com'] = 'Y:' + Date.now();
    if (hist === 'unknown') vm.runInContext('historyLookups = HISTORY_LOOKUP_BUDGET', c);
    const m = mk(o || {});
    const v = c.analyzeMessage(m);
    return { c, m, v, rule: v.signals ? c.getRuleFromSignals(v.signals).rule : null };
  };
  { const r = run('none');
    check('no history: convicted as Rule 14, even though the shared ESP domain itself has history (the key is the address)', r.v.isSpam === true && r.rule === 'Rule 14', JSON.stringify({ s: r.v.isSpam, r: r.rule }));
    const errs = []; r.c.logError = (x) => errs.push(String(x));
    r.c.disposeDetectedMessage(r.m, fakeThread([r.m], r.c.calls), r.v.signals, true);
    check('Rule 14 PERMANENTLY DELETES behind the Drive archive (v6.100.0)', r.c.calls.some(x => x.op === 'batchDelete'), JSON.stringify(r.c.calls.map(x => x.op)));
    check('Rule 14 is a KNOWN rule (no "Unidentified rule" error)', !errs.some(e => /Unidentified rule/.test(e)), errs.join(' | '));
    const c2 = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
    c2.props[c2.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
    const m2 = mk({}); const v2 = c2.analyzeMessage(m2);
    c2.disposeDetectedMessage(m2, fakeThread([m2], c2.calls), v2.signals, false);
    check('Rule 14 with NO Drive archive is quarantined, never deleted (the archive gate)',
          v2.isSpam === true && !c2.calls.some(x => x.op === 'batchDelete'), JSON.stringify(c2.calls.map(x => x.op)));
  }
  { const r = run('known');
    check('sender WITH history: not convicted (the gate)', r.v.isSpam === false && r.v.signals.pitchScore === true, JSON.stringify({ s: r.v.isSpam }));
  }
  { const r = run('unknown');
    check('history UNKNOWN (lookup budget spent): not convicted (fail open)', r.v.isSpam === false, JSON.stringify({ s: r.v.isSpam }));
    check('...and reported as unevaluated so it is retried, not stamped clean for good', r.v.unevaluated === 'error', JSON.stringify(r.v.unevaluated));
  }
  { // The address is allowlisted before it reaches a Gmail query.
    const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
    const searches = []; c.GmailApp.search = (q) => { searches.push(q); return []; };
    const v = c.analyzeMessage(mk({ from: 'Mill <mill@evil.example -label:x>' }));
    check('an address with an operator or space is never put in a query, and is retried (unknown)',
          !searches.some(q => /evil\.example/.test(q)) && v.isSpam === false && v.unevaluated === 'error', JSON.stringify(searches));
    check('address cache keys are short hashes, domain keys stay plain',
          /^HIST_A[0-9a-f]{1,8}$/.test(c.historyCacheKey('a.b@c.example')) && c.historyCacheKey('c.example') === 'HIST_c.example');
  }
  { const r = run('none', { lu: false });
    check('no history but no List-Unsubscribe: not convicted', r.v.isSpam === false);
  }
  {
    const c = makeCtx({ searchResults: {} });
    const seen = [];
    c.GmailApp.search = (q) => { seen.push(q); return []; };
    c.senderHasHistory('daily.fresh.freshbrandnews.example@email.cyberimpact.com');
    check('the history query demands is:read and excludes the quarantine label',
          seen.some(q => /is:read/.test(q) && /-label:Phishing/.test(q)), seen.join(' | '));
  }
  // Rule 14 is last: every standalone-convicting signal outranks it.
  {
    const others = ['millFooterAddress', 'blacklistedRelayIdentity', 'sponsoredAdTemplate', 'calendarLure',
                    'callbackPhishing', 'brandMismatchedCta', 'serviceImpersonation', 'emptySubjectWithAttachment'];
    const wrong = others.filter(k => base.getRuleFromSignals(Object.assign({ clickbaitCount: 0, pitchScore: true }, { [k]: true })).rule === 'Rule 14');
    check('no standalone-convicting signal is outranked by Rule 14', wrong.length === 0, wrong.join(','));
  }
  check('pitchScore alone is an inbox conviction under Rule 14',
        base.makeVerdict({ clickbaitCount: 0, pitchScore: true }) === true && base.getRuleFromSignals({ clickbaitCount: 0, pitchScore: true }).rule === 'Rule 14');
  check('pitchScore corroborates a Gmail spam verdict (it deletes as an inbox conviction)', base.hasCorroboratingSignal({ clickbaitCount: 0, pitchScore: true }) === true);
  check('PITCH_SCORE appears in the signals CSV', base.buildSignalsCsv({ pitchScore: true }).indexOf('PITCH_SCORE') !== -1);
  check('pitch-score appears in the Spam-folder description', base.describeSignals({ pitchScore: true }).indexOf('pitch-score') !== -1);
  {
    const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
    c.props[c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
    const realFolder = c.DriveApp.getFolderById;
    c.DriveApp.getFolderById = (id) => { const f = realFolder(id), cf = f.createFile;
      f.createFile = function() { c.calls.push({ op: 'driveCreateFile' }); return cf.apply(this, arguments); }; return f; };
    const m = mk({}); const th = fakeThread([m], c.calls);
    c.GmailApp.search = () => [th]; c.GmailApp.getMessagesForThreads = () => [[m]];
    c.recheckRecentSpamChecked(true);
    const ops = c.calls.map(x => x.op);
    check('the post-deploy RECHECK archives a Rule 14 match to Drive, then DELETES it',
          ops.indexOf('batchDelete') !== -1 && ops.indexOf('driveCreateFile') !== -1 &&
          ops.indexOf('driveCreateFile') < ops.indexOf('batchDelete'), JSON.stringify(ops));
    // A sender WITH history is never deleted by the recheck either.
    const k = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
    k.props[k.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'Y:' + Date.now();
    const mk2 = mk({}); const th2 = fakeThread([mk2], k.calls);
    k.GmailApp.search = () => [th2]; k.GmailApp.getMessagesForThreads = () => [[mk2]];
    k.recheckRecentSpamChecked(true);
    check('the recheck never deletes a Rule 14 candidate whose sender has history',
          !k.calls.some(x => x.op === 'batchDelete'), JSON.stringify(k.calls.map(x => x.op)));
  }
  {
    // Spam-folder review reads signals directly: the no-history gate must hold THERE too.
    const spamFolder = (hist) => {
      const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      const KEY = c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com');
      c.props[KEY] = (hist === 'known' ? 'Y:' : 'N:') + Date.now();
      const m = mk({}); const t = fakeThread([m], c.calls);
      c.GmailApp.search = (q) => (q.indexOf('older_than') === -1 ? [t] : []);
      c.GmailApp.getMessagesForThreads = ts => ts.map(x => x.__messages);
      c.reviewGmailSpam();
      return c.calls.some(x => x.op === 'batchDelete');
    };
    check('Spam folder: a Rule 14 candidate from a sender with NO history is deleted now (corroborated)', spamFolder('none') === true);
    check('Spam folder: the same mail from a sender WITH history is NOT deleted (waits out the grace period)', spamFolder('known') === false);
    check('the address-history cache expires in 3 days, a domain answer in 30',
          (() => { const c = makeCtx(); const a = c.historyCacheKey('a.b@c.example'), d = c.historyCacheKey('c.example');
                   c.GmailApp.search = () => []; let n = 0; const real = c.GmailApp.search; c.GmailApp.search = (q) => { n++; return real(q); };
                   c.props[a] = 'Y:' + (Date.now() - 4 * 24 * 3600 * 1000); c.props[d] = 'Y:' + (Date.now() - 4 * 24 * 3600 * 1000);
                   const addr = c.senderHasHistory('a.b@c.example'); const afterAddr = n;
                   const dom = c.senderHasHistory('c.example');
                   return afterAddr > 0 && n === afterAddr && dom === true; })());
    // Recheck: a message the owner already read, or starred, is held, never deleted.
    const recheck = (touch) => {
      const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      c.props[c.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
      const m = mk({}); touch(m); const t = fakeThread([m], c.calls);
      c.GmailApp.search = () => [t]; c.GmailApp.getMessagesForThreads = () => [[m]];
      c.recheckRecentSpamChecked(true);
      return { deleted: c.calls.some(x => x.op === 'batchDelete'), held: t.__labels.indexOf('SuspectedSpam') !== -1 };
    };
    let r = recheck(m => { m.isUnread = () => false; });
    check('recheck: a READ Rule 14 candidate is held, not deleted', !r.deleted && r.held, JSON.stringify(r));
    r = recheck(m => { m.isStarred = () => true; });
    check('recheck: a STARRED Rule 14 candidate is held, not deleted', !r.deleted && r.held, JSON.stringify(r));
    r = recheck(() => {});
    check('recheck: an unread, unstarred Rule 14 candidate is deleted', r.deleted && !r.held, JSON.stringify(r));
  }
  {
    // v6.103.0: the gate also asks "has the owner READ mail from this exact domain under this
    // exact display name?" (BetaKit, 2026-11-18: newsletter@ was read, alex.riehl@ was new).
    const OLD = new Date(Date.now() - 10 * 24 * 3600 * 1000);
    const prior = (o) => { const m = phishMessage(o.id || 'mPRIOR');
      m.getFrom = () => o.from; m.isUnread = () => !!o.unread; m.getDate = () => o.date || OLD; return m; };
    const gate = (from, priors, o) => {
      o = o || {};
      const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      const addr = from.substring(from.indexOf('<') + 1, from.indexOf('>')).toLowerCase();
      c.props[c.historyCacheKey(addr)] = 'N:' + Date.now();            // the exact address is new
      if (o.budget !== undefined) vm.runInContext('historyLookups = HISTORY_LOOKUP_BUDGET - ' + o.budget, c);
      const qs = [];
      c.GmailApp.search = (q) => { qs.push(q); if (!priors.length) return []; const t = fakeThread(priors);
        (o.threadLabels || []).forEach(l => t.__labels.push(l)); return [t]; };
      c.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
      const m = mk({ from }); if (o.self) priors.push(m);
      const v = c.analyzeMessage(m);
      return { v, qs, c, m };
    };
    let r = gate('Tech Weekly <alex.riehl@techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>' })]);
    check('new address, but the SAME display name on the SAME domain was read before: not convicted (the BetaKit miss)',
          r.v.isSpam === false && r.v.signals.pitchScore === true, JSON.stringify({ s: r.v.isSpam, q: r.qs }));
    check('...the domain query keeps is:read, older_than:2d and the quarantine exclusion',
          r.qs.some(q => /^from:techweekly\.example /.test(q) && /is:read/.test(q) && /older_than:2d/.test(q) && /-label:Phishing/.test(q)), r.qs.join(' | '));
    check('...and the answer is cached (no second search for the next issue)',
          (() => { const n = r.qs.length; r.c.analyzeMessage(mk({ from: 'Tech Weekly <alex.riehl@techweekly.example>' })); return r.qs.length === n; })());
    for (const l of ['SuspectedSpam', 'Phishing', 'SpamDetectorPurge', 'SpamMissed']) {
      r = gate('Trend Watchers Lab <ivy.hart.trendwatcherslab.com@email.cyberimpact.com>',
               [prior({ from: '"Trend Watchers Lab" <cole.emerson.trendwatcherslab.com@email.cyberimpact.com>' })], { threadLabels: [l, 'SpamChecked'] });
      check('a READ prior under the same name that the script labelled ' + l + ' is not history: the rotating mill is still convicted', r.v.isSpam === true);
      const aq = []; r.c.GmailApp.search = (q) => { aq.push(q); return []; }; r.c.senderHasHistory('someone@new-sender.example');
      check('...and ' + l + ' is excluded in BOTH history queries (domain+name and exact address)',
            r.qs.length === 1 && r.qs[0].indexOf('-label:' + l) !== -1 && aq.some(q => /is:read/.test(q) && q.indexOf('-label:' + l) !== -1), r.qs.concat(aq).join(' | '));
    }
    r = gate('Macro View Digest <x.macro@email.cyberimpact.com>', [prior({ from: 'Some Real Charity <news.charity@email.cyberimpact.com>' })]);
    check('a shared-ESP domain the owner reads under ANOTHER display name: still convicted', r.v.isSpam === true);
    r = gate('Tech Weekly <alex@techweekly-news.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>' })]);
    check('same display name on a lookalike domain: still convicted', r.v.isSpam === true);
    r = gate('Tech Weekly <alex@mail.techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>' })]);
    check('same display name on a SUBdomain (Gmail from: would match it): still convicted, the host must be exact', r.v.isSpam === true);
    r = gate('Tech Weekly <alex.riehl@techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>', unread: true })]);
    check('prior mail under that name was never opened: still convicted', r.v.isSpam === true);
    r = gate('Tech Weekly <alex.riehl@techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>', date: new Date() })]);
    check('prior mail under that name is under 2 days old: still convicted', r.v.isSpam === true);
    r = gate('Tech Weekly <alex.riehl@techweekly.example>', [], { self: true });
    check('the message being judged is never its own history', (() => {
      const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      c.props[c.historyCacheKey('alex.riehl@techweekly.example')] = 'N:' + Date.now();
      const m = mk({ from: 'Tech Weekly <alex.riehl@techweekly.example>' }); m.isUnread = () => false; m.getDate = () => OLD;
      c.GmailApp.search = () => [fakeThread([m])]; c.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
      return c.analyzeMessage(m).isSpam === true; })());
    r = gate('<alex.riehl@techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>' })]);
    check('no display name: nothing to match, the address answer stands (convicted, no domain search)',
          r.v.isSpam === true && r.qs.length === 0, r.qs.join(' | '));
    r = gate('Tech Weekly <alex.riehl@techweekly.example>', [prior({ from: 'Tech Weekly <newsletter@techweekly.example>' })], { budget: 0 });
    check('lookup budget spent before the domain check: not convicted, reported unevaluated (retried)',
          r.v.isSpam === false && r.v.unevaluated === 'error', JSON.stringify(r.v.unevaluated));
    r = gate('"Freedman, Geoff" <a.b@c-pub.example>', [prior({ from: 'Geoff Freedman <news@c-pub.example>' })]);
    check('display names compare after headerDisplayName() normalisation', r.v.isSpam === false);
    check('the lookup budget still judges three new senders in one run (two lookups each)', (() => {
      const c = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      c.GmailApp.search = () => []; c.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
      return ['A One <a@one.example>', 'B Two <b@two.example>', 'C Three <c@three.example>']
        .map(f => c.analyzeMessage(mk({ from: f }))).every(v => v.isSpam === true && v.unevaluated === false); })());
    check('the Spam-folder path goes through the same gate', /senderHistoryGate\(message\) !== false/.test(
      fs.readFileSync(path.join(__dirname, '..', 'src', 'SpamFolder.gs'), 'utf8')));
  }
  {
    // v6.103.0: a deleted false positive comes back from Drive. restoreFromArchive() (the by-hand
    // entry point) was removed in v6.107.0; restoreIds() drives the same per-message work.
    const restoreIds = (c) => {
      const ids = String(c.props.RESTORE_MESSAGE_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
      if (!ids.length) return 0;
      const f = c.restoreArchiveFolders(), L = c.restoreLabelIds(); let n = 0; const left = [];
      for (const id of ids) { try { c.restoreOneFromArchive(id, f, L); n++; } catch (e) { left.push(id); } }
      if (left.length) c.props.RESTORE_MESSAGE_IDS = left.join(','); else delete c.props.RESTORE_MESSAGE_IDS;
      return n;
    };
    const setup = (ids, names, byFolder) => {
      const c = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
      if (ids !== null) c.props.RESTORE_MESSAGE_IDS = ids;
      const inserted = [];
      const mkFile = n => ({ getName: () => n, getBlob: () => ({ name: n, ct: null, setContentType(t) { this.ct = t; return this; } }) });
      const tree = byFolder || { 'Detected': names };
      const folder = (list) => { const files = list.map(mkFile);
        return { getFiles: () => { let i = 0; return { hasNext: () => i < files.length, next: () => files[i++] }; } }; };
      c.DriveApp.getFolderById = () => ({ getFoldersByName: (n) => { let done = !(n in tree);
        return { hasNext: () => !done, next: () => { done = true; return folder(tree[n]); } }; } });
      c.Gmail.Users.Labels.list = () => ({ labels: [{ id: 'L_CHK', name: 'SpamChecked' }, { id: 'L_RST', name: 'SpamRestored' }] });
      c.Gmail.Users.Messages.insert = (res, user, blob, args) => { inserted.push({ res, blob, args }); return { id: 'new' + inserted.length }; };
      return { c, inserted };
    };
    let t = setup('1a1f098325758ca8', ['2026-11-18T21-38-11Z_1a1f0983.eml', '2026-11-18T21-00-00Z_deadbeef.eml']);
    let n = restoreIds(t.c);
    const ins = t.inserted[0] || { res: {}, args: {}, blob: {} };
    check('restore: the matching archive is inserted into the inbox, read, SpamChecked + SpamRestored, dated by its Date header',
          n === 1 && t.inserted.length === 1 && JSON.stringify(ins.res.labelIds) === JSON.stringify(['INBOX', 'L_CHK', 'L_RST']) &&
          ins.args.internalDateSource === 'dateHeader' && ins.blob.ct === 'message/rfc822', JSON.stringify(t.inserted));
    t = setup('1a1f098325758ca8, cafebabe00000001', ['x_1a1f0983.eml']);
    n = restoreIds(t.c);
    check('restore: an id with no archive fails alone; the rest restore', n === 1 && t.inserted.length === 1);
    t = setup('1a1f0983', ['x_1a1f0983.eml']);
    check('restore: an 8-digit id is refused (it cannot prove the other 8 digits)', restoreIds(t.c) === 0 && t.inserted.length === 0);
    t = setup('1a1f098325758ca8', null, { 'False Negatives': ['2026-11-18T21-38-11Z_1a1f0983.eml'] });
    check('restore: a recheck delete (archived under False Negatives/) is found', restoreIds(t.c) === 1);
    t = setup('1a1f098325758ca8', null, { 'Spam Folder': ['1a1f098325758ca8.eml', '1a1f0983ffffffff.eml'] });
    check('restore: a Spam-folder copy is found by its full id, not its prefix',
          restoreIds(t.c) === 1 && t.inserted[0].blob.name === '1a1f098325758ca8.eml', JSON.stringify(t.inserted.map(x => x.blob.name)));
    t = setup('1a1f098325758ca8', null, { 'Spam Folder': ['1a1f098325758ca8.eml'], 'Detected': ['2026-11-18T21-38-11Z_1a1f0983.eml'] });
    check('restore: an aged-out Gmail-spam mail (Spam Folder/ copy AND Detected/ archive) restores from the exact-id copy',
          restoreIds(t.c) === 1 && t.inserted.length === 1 && t.inserted[0].blob.name === '1a1f098325758ca8.eml', JSON.stringify(t.inserted.map(x => x.blob.name)));
    t = setup('1a1f098325758ca8', null, { 'Detected': ['a_1a1f0983.eml'], 'False Negatives': ['b_1a1f0983.eml'] });
    check('restore: candidates in two folders are refused, never guessed', restoreIds(t.c) === 0 && t.inserted.length === 0);
    t = setup("1a1f098325758ca8' or '", ['x_1a1f0983.eml']);
    n = restoreIds(t.c);
    check('restore: a non-hex id is refused, never matched', n === 0 && t.inserted.length === 0);
    t = setup('1a1f098325758ca8', ['a_1a1f0983.eml', 'b_1a1f0983.eml']);
    check('restore: two archives with the same id8 are refused, never guessed', restoreIds(t.c) === 0 && t.inserted.length === 0);
    t = setup(null, []);
    check('restore: the by-hand restoreFromArchive() entry point is gone (one way in: the Restore tab)',
          vm.runInContext('typeof restoreFromArchive', t.c) === 'undefined');
    // v6.105.0: the Sheet's "Restore" tab, read by a maintenance step.
    const tab = (rows, opts) => {
      opts = opts || {};
      const t = setup(null, ['2026-11-18T21-38-11Z_1a1f0983.eml']);
      t.c.props.SPAM_LOG_SHEET_ID = 'sheet1';
      const writes = []; let created = null;
      const data = [['Gmail Message ID', 'Status', 'Detail', 'Done At']].concat(rows || []);
      const sheet = {
        getLastRow: () => data.length,
        getRange(r, c, nr, nc) {
          if (typeof r === 'string') return { setNumberFormat(f) { created && (created.fmt = f); } };
          return { getValues: () => data.slice(r - 1, r - 1 + nr).map(x => x.slice(c - 1, c - 1 + nc)),
                   setValues: (v) => { writes.push({ r, c, v }); for (let i = 0; i < v.length; i++) for (let j = 0; j < v[i].length; j++) data[r - 1 + i][c - 1 + j] = v[i][j]; } };
        }
      };
      t.c.SpreadsheetApp = { openById: () => ({
        getSheetByName: (n) => (opts.noTab || n !== 'Restore') ? null : sheet,
        insertSheet: (n) => { created = { name: n }; return { getRange: (a, b, c2, d) => typeof a === 'string'
          ? { setNumberFormat(f) { created.fmt = f; } } : { setValues(v) { created.header = v; } } }; } }) };
      const n = t.c.processRestoreRequests();
      return { n, data, writes, created, inserted: t.inserted };
    };
    let rt = tab([['1a1f098325758ca8', '', '', ''], ['cafebabe00000001', 'RESTORED', 'earlier', 'x'], ['', '', '', '']]);
    check('Restore tab: a row with an id and no status is restored, and RESTORED is written back',
          rt.n === 1 && rt.inserted.length === 1 && rt.data[1][1] === 'RESTORED' && /1a1f0983\.eml -> new1/.test(rt.data[1][2]),
          JSON.stringify(rt.data));
    check('Restore tab: a row that already has a status is never redone', rt.data[2][2] === 'earlier' && rt.inserted.length === 1);
    rt = tab([['deadbeef00000001', '', '', ''], ['nonsense', '', '', '']]);
    check('Restore tab: a missing archive and a bad id are written back as FAILED with the reason, nothing inserted',
          rt.n === 0 && rt.inserted.length === 0 && rt.data[1][1] === 'FAILED' && /no archive/.test(rt.data[1][2]) &&
          rt.data[2][1] === 'FAILED' && /16-digit/.test(rt.data[2][2]), JSON.stringify(rt.data));
    rt = tab([["'1a1f098325758ca8", '', '', '']]);
    check('Restore tab: a leading apostrophe (Sheets text marker) is tolerated', rt.n === 1);
    rt = tab(Array.from({ length: 15 }, () => ['1a1f098325758ca8', '', '', '']));
    check('Restore tab: at most RESTORE_MAX_PER_RUN rows per run', rt.inserted.length === 10 && rt.data[10][1] === 'RESTORED' && rt.data[11][1] === '', JSON.stringify(rt.data.map(r => r[1])));
    rt = tab([], { noTab: true });
    check('Restore tab: created when missing, column A as plain text, header written, nothing restored',
          rt.n === 0 && rt.created && rt.created.name === 'Restore' && rt.created.fmt === '@' &&
          JSON.stringify(rt.created.header) === JSON.stringify([['Gmail Message ID', 'Status', 'Detail', 'Done At']]), JSON.stringify(rt.created));
    rt = tab([]);
    check('Restore tab: nothing pending means no Drive scan and no insert', rt.n === 0 && rt.inserted.length === 0);
    check('processRestoreRequests runs as the FIRST maintenance step',
          /logInfo\('Running periodic maintenance'\);[\s\S]*?runMaintenanceStep\('processRestoreRequests'[\s\S]*?runMaintenanceStep\('checkFalseNegatives'/.test(
            fs.readFileSync(path.join(__dirname, '..', 'src', 'Maintenance.gs'), 'utf8')));
    {
      // v6.107.0: a restored thread that a later reply brings back past the query is still left alone.
      const k = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      k.props[k.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
      const restoredMsg = mk({}); const reply = phishMessage('mReply'); reply.getFrom = () => 'Me <me@example.org>';
      const th = fakeThread([restoredMsg, reply], k.calls); th.__labels.push('SpamRestored');
      k.GmailApp.search = () => [th]; k.GmailApp.getMessagesForThreads = () => [[restoredMsg, reply]];
      k.recheckRecentSpamChecked(true);
      check('recheck: a thread holding a RESTORED message is neither held nor deleted, even when the query lets it through',
            !k.calls.some(x => x.op === 'batchDelete') && th.__labels.indexOf('SuspectedSpam') === -1,
            JSON.stringify({ ops: k.calls.map(x => x.op), labels: th.__labels }));
      const k2 = on(makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } }));
      k2.props[k2.historyCacheKey('daily.fresh.freshbrandnews.example@email.cyberimpact.com')] = 'N:' + Date.now();
      const m2 = mk({}); const th2 = fakeThread([m2, reply], k2.calls);
      k2.GmailApp.search = () => [th2]; k2.GmailApp.getMessagesForThreads = () => [[m2, reply]];
      k2.recheckRecentSpamChecked(true);
      check('...control: the same thread WITHOUT the restored label is held as before', th2.__labels.indexOf('SuspectedSpam') !== -1,
            JSON.stringify(th2.__labels));
    }
    check('the recheck skips restored mail',
          /-label:' \+ CONFIG\.restoredLabel/.test(fs.readFileSync(path.join(__dirname, '..', 'src', 'Maintenance.gs'), 'utf8')));
    check('betakit.com is whitelisted', makeCtx().getWhitelist().indexOf('betakit.com') !== -1);
  }
  check('Rule 14 is in the destructive list and not in the quarantine list',
        /DESTRUCTIVE_RULES = \[[^\]]*Rule 14/.test(fs.readFileSync(path.join(__dirname, '..', 'src', 'Disposition.gs'), 'utf8')) &&
        !/QUARANTINE_RULES = \[[^\]]*Rule 14/.test(fs.readFileSync(path.join(__dirname, '..', 'src', 'Disposition.gs'), 'utf8')));
}

console.log('\n=== v6.106.0: the shadow observer is gone, its leftovers are purged ===');
{
  const fs = require('fs'), path = require('path');
  const c = makeCtx({ props: { 'SHADOW_HIST_email.cyberimpact.com': 'Y:1', 'SHADOW_HIST_Aa1b2c3': 'N:1', 'HIST_Aa1b2c3': 'N:1',
                               SHADOW_SELFTEST_VERSION: '6.96.0', SHADOW_SELFTEST_TRY: 'x', SPAM_LOG_SHEET_ID: 's' } });
  const deleted = [];
  const tabs = { Shadow: { name: 'Shadow' }, 'Raw Log': { name: 'Raw Log' } };
  c.SpreadsheetApp = { openById: () => ({ getSheetByName: n => tabs[n] || null, deleteSheet: t => { deleted.push(t.name); delete tabs[t.name]; } }) };
  const n = c.purgeShadowLeftovers();
  check('purge: the Sheet\'s "Shadow" tab is deleted, and only that tab', JSON.stringify(deleted) === '["Shadow"]', JSON.stringify(deleted));
  check('purge: every old-prefix history key and the self-test markers are deleted', n === 4 && !('SHADOW_HIST_Aa1b2c3' in c.props) &&
        !('SHADOW_HIST_email.cyberimpact.com' in c.props) && !('SHADOW_SELFTEST_VERSION' in c.props) && !('SHADOW_SELFTEST_TRY' in c.props));
  check('purge: the gate\'s current-prefix answers and unrelated properties are kept',
        c.props.HIST_Aa1b2c3 === 'N:1' && c.props.SPAM_LOG_SHEET_ID === 's');
  check('purge: nothing left means nothing deleted', c.purgeShadowLeftovers() === 0);
  for (const gone of ['observeShadow', 'flushShadowRows', 'queueShadowRow', 'docLureHost', 'repeatStats', 'SHADOW_THEME_PATTERNS']) {
    check('removed: ' + gone, vm.runInContext('typeof ' + gone, c) === 'undefined');
  }
  check('purge runs only on a version change', /if \(versionChanged\) runMaintenanceStep\('purgeShadowLeftovers'/.test(
    fs.readFileSync(path.join(__dirname, '..', 'src', 'Maintenance.gs'), 'utf8')));
}

console.log('\n=== v6.104.0: a whitelisted address in the display name is not an exemption ===');
{
  const c = makeCtx();
  const msg = (from) => { const m = phishMessage('mWL'); m.getFrom = () => from; m.getRawContent = () => 'X-SES-Outgoing: 1\r\n\r\nbody'; return m; };
  const cases = [
    ['"FinRiseX <news@betakit.com>" <team@your.finrisex.com>', false],
    ['FinRiseX <news@betakit.com> <team@your.finrisex.com>', false],
    ['team@your.finrisex.com (FinRiseX <news@betakit.com>)', false],
    ['BetaKit <alex.riehl@betakit.com>', true],
    ['"Riehl, Alex" <alex.riehl@betakit.com>', true],
    ['alex.riehl@betakit.com', true],
    ['BetaKit <alex.riehl@betakit.com>  ', true],
    ['"news@betakit.com" <alex.riehl@betakit.com>', true],
    // PR #33 review: staff-via-platform senders put an address in the name; they stay whitelisted.
    ['"Madison (missioncreekah@gmail.com)" <no-reply@app.ezyvet.com>', true],
    ['X <"team"@mill.example> <news@betakit.com>', false],
    ['X <team(c)@mill.example> <news@betakit.com>', false],
    ['X <team @mill.example> <news@betakit.com>', false],
    ['Name <news@betakit.com> (team@mill.example)', false],
    ['x\ufeff@mill.example <news@betakit.com>', true],
    ['x\x1c@mill.example <news@betakit.com>', true],
    ['(news@betakit.com) team@mill.example', false],
    ['alex.riehl@betakit.com (BetaKit)', true],
    ['<news@betakit.com\ufeff>', false],
    ['<news@betakit.com\x1c>', false],
  ];
  for (const [from, want] of cases) {
    check('collectSignals ' + (want ? 'whitelists ' : 'judges ') + from, (c.collectSignals(msg(from)) === null) === want);
    check('isWhitelistedSender agrees for ' + from, c.isWhitelistedSender(msg(from)) === want);
  }
  { // The vet receipt misfiled by Gmail must still never be deleted by the Spam-folder review.
    const v = makeCtx({ props: { SPAM_LOG_FOLDER_ID: 'folder123' } });
    const m = msg('"Madison (missioncreekah@gmail.com)" <no-reply@app.ezyvet.com>');
    check('an ezyvet receipt (Gmail address in the display name) is still whitelisted for the Spam-folder review', v.isWhitelistedSender(m) === true);
  }
  check('the quoted-name bypass is now judged on the real address: Rule 1 (bulk + blacklisted finrisex.com)',
        c.analyzeMessage(msg('"FinRiseX <news@betakit.com>" <team@your.finrisex.com>')).isSpam === true);
  check('extractEmailAddress takes the trailing angle-addr',
        c.extractEmailAddress('"A <x@good.example>" <y@real.example>') === 'y@real.example' &&
        c.extractEmailAddress('Name <a@b.example>') === 'a@b.example' &&
        c.extractEmailAddress('a@b.example (Name)') === 'a@b.example');
  const big = '<'.repeat(100000) + ' <a@b.example>';
  const t0 = Date.now(); c.extractEmailAddress(big); c.whitelistEntryForFrom(big, ['b.example']);
  check('100 KB From header handled in under 200 ms', Date.now() - t0 < 200, (Date.now() - t0) + ' ms');
}

console.log('\n=== Signal 12: headline-then-brand From name (corroboration only) ===');
{
  const ctx = makeCtx();
  const nameOf = (display) => {
    const m = phishMessage('mH12');
    m.getFrom = () => display + ' <daily@read.example-mill.com>';
    m.getSubject = () => 'Weekly digest';
    m.getRawContent = () => 'Received: from x\r\n\r\nhi';
    m.getBody = () => '<p>hi</p>';
    return ctx.collectSignals(m);
  };
  const fires = (d) => nameOf(d).headlineFromName === true;
  check('the real miss fires Signal 12',
        fires('"Stop Eating Fruit This Way - (Smart Fund Insiders)"'));
  check('a pipe separator fires', fires('Imminent Heart Attack | FinRiseX Publishing'));
  check('an en dash separator fires', fires('Grocery Store Mistake \u2013 Frontier Capital'));
  check('a one-word headline does not fire', !fires('URGENT - James Dutton'));
  check('a hyphenated word is not a separator', !fires('Pre-IPO Round Closes'));
  check('a plain brand name does not fire', !fires('Stripe'));
  check('nothing after the separator does not fire', !fires('Stop Eating Fruit -'));
  check('the address alone does not fire', !fires(''));

  // From is cut to LIMITS.maxFromChars before Signal 12 sees it, so a
  // 100 KB header is bounded by the truncation, not by the scan. Both inputs
  // reach the word split ('a ' x N before the separator), which ' -' x N
  // would not: its first match has an empty headline.
  const t0 = Date.now();
  nameOf('a '.repeat(50000) + '- x');
  check('a 100 KB From header is bounded by maxFromChars (< 1 s)',
        Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');

  const alone = { clickbaitCount: 0, headlineFromName: true };
  check('headlineFromName alone is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false &&
        ctx.getRuleFromSignals(alone).rule === 'NONE');
  const bulkPlusTwo = { clickbaitCount: 0, bulkEmailService: true,
                        headlineFromName: true, fearMongering: true };
  check('headlineFromName never counts as an inbox behaviour (bulk + fear + it)',
        ctx.makeVerdict(bulkPlusTwo) === false &&
        ctx.getRuleFromSignals(bulkPlusTwo).rule === 'NONE');
  check('headlineFromName alone does not corroborate',
        ctx.hasCorroboratingSignal(alone) === false);
  check('headlineFromName + fear corroborates (the real miss)',
        ctx.hasCorroboratingSignal({ clickbaitCount: 0, headlineFromName: true,
                                     fearMongering: true }) === true);
  check('the From name scores ONE point even when 1c and 12 both fire',
        ctx.hasCorroboratingSignal({ clickbaitCount: 0, headlineFromName: true,
                                     suspiciousFromName: true }) === false);
  check('HEADLINE_FROM appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('HEADLINE_FROM') !== -1);
}

console.log('\n=== Signal 13: Bcc\'d ALL-CAPS free-mail note with an attachment (corroboration only) ===');
{
  const ctx = makeCtx();
  const SHOUT = 'CHARITY AND ORPHANAGE.\r\n\r\nPLEASE SEE READ AND VIEW THE ATTACHMENT FILE PROPOSAL ' +
                'AND GET BACK TO ME. I AWAIT YOUR URGENT REPLY REMAINS BLESSED.';
  const note = (o) => {
    o = Object.assign({ from: 'Hind Houda <hindhouda2014@gmail.com>',
                        to: 'mrcaroleunicedora@gmail.com',
                        delivered: 'geoff.c.freedman@gmail.com', cc: '',
                        body: SHOUT, attach: true }, o || {});
    const m = phishMessage('mH13');
    m.getFrom = () => o.from;
    m.getTo = () => o.to;
    m.getSubject = () => 'CHARITY AND ORPHANAGE HOMES.';
    m.getPlainBody = () => o.body;
    m.getBody = () => '<p>' + o.body + '</p>';
    m.getAttachments = () => o.attach ? [{ getName: () => 'DEAR BELOVED ONE.docx' }] : [];
    m.getRawContent = () => (o.delivered ? 'Delivered-To: ' + o.delivered + '\r\n' : '') +
                            (o.cc ? 'Cc: ' + o.cc + '\r\n' : '') + '\r\n' + o.body;
    return ctx.collectSignals(m);
  };
  const fires = (o) => note(o).attachmentPayloadScam === true;
  check('the real miss fires Signal 13', fires());
  check('a lower-case "see attached" note does not fire',
        !fires({ body: 'hi all, please see the attached proposal and let me know what you think of the plan for next week, thanks' }));
  check('mixed case below 70% upper does not fire',
        !fires({ body: 'PLEASE see the attached proposal and let me know what you think of it when you have a moment' }));
  check('fewer than 40 letters does not fire', !fires({ body: 'SEE ATTACHED' }));
  check('no attachment does not fire', !fires({ attach: false }));
  check('a link in the body does not fire', !fires({ body: SHOUT + ' HTTP://EXAMPLE.COM' }));
  check('a www. link in the body does not fire', !fires({ body: SHOUT + ' WWW.EXAMPLE.COM' }));
  // Boundaries: 40 letters / 70% upper / 1500 chars are inclusive.
  const pad = (n) => 'A'.repeat(n);
  check('exactly 40 letters fires', fires({ body: pad(40) }));
  check('39 letters does not fire', !fires({ body: pad(39) }));
  check('exactly 70% upper fires', fires({ body: pad(28) + 'a'.repeat(12) }));
  check('just under 70% upper does not fire', !fires({ body: pad(27) + 'a'.repeat(13) }));
  check('cased astral letters count as letters (Deseret, 40 upper)', fires({ body: '\u{10400}'.repeat(40) }));
  check('astral lower-case drags the ratio down (28/12 fires, 27/13 not)',
        fires({ body: '\u{10400}'.repeat(28) + '\u{10428}'.repeat(12) }) &&
        !fires({ body: '\u{10400}'.repeat(27) + '\u{10428}'.repeat(13) }));
  check('length counts UTF-16 units (751 astral = 1502 > 1500)',
        !fires({ body: '\u{10400}'.repeat(751) }) && fires({ body: '\u{10400}'.repeat(750) }));
  check('exactly 1500 chars fires', fires({ body: pad(1500) }));
  check('1501 chars does not fire', !fires({ body: pad(1501) }));
  check('a long body (> attachmentNoteMaxChars) does not fire',
        !fires({ body: SHOUT + ' ' + 'A'.repeat(1600) }));
  check('we are in To (not Bcc) does not fire',
        !fires({ to: 'Geoff <geoff.c.freedman@gmail.com>, x@y.com' }));
  check('we are in To via +tag/dots canonical form does not fire',
        !fires({ to: 'g.e.o.ff.c.freedman+news@gmail.com' }));
  check('we are in Cc does not fire', !fires({ cc: 'geoff.c.freedman@gmail.com' }));
  check('no Delivered-To header does not fire (cannot tell if Bcc)', !fires({ delivered: '' }));
  check('a company sender (not free mail) does not fire',
        !fires({ from: 'Hind <hind@charity-homes.org>' }));

  const alone = { clickbaitCount: 0, attachmentPayloadScam: true };
  check('attachmentPayloadScam alone is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false && ctx.getRuleFromSignals(alone).rule === 'NONE');
  check('attachmentPayloadScam + bulk + 2 behaviours is not a verdict through it',
        ctx.makeVerdict({ clickbaitCount: 0, bulkEmailService: true, attachmentPayloadScam: true,
                          fearMongering: true }) === false);
  check('attachmentPayloadScam corroborates a Gmail Spam verdict',
        ctx.hasCorroboratingSignal(alone) === true);
  check('ATTACHMENT_PAYLOAD_SCAM appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('ATTACHMENT_PAYLOAD_SCAM') !== -1);
  check('attachment-payload-scam appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('attachment-payload-scam') !== -1);

  const t0 = Date.now();
  const big = note({ body: 'A'.repeat(90000) });
  check('a 90 KB body does not fire and stays fast (< 1 s)',
        big.attachmentPayloadScam === false && Date.now() - t0 < 1000);
}

// ── Signal 18: sender on a TLD that does not exist (v6.110.0) ──────────────
// The real miss, the three conditions, and every false positive the PR #39 review built.
{
  console.log('\n=== Signal 18: fakeTldSender ===');
  const ctx = makeCtx();
  const fs = require('fs');
  const path = require('path');
  const real = fs.readFileSync(path.join(__dirname, 'spam_folder_examples',
    'Photos and Videos at Risk of Permanent Deletion - Cloud-Storage.eml'), 'utf8');
  const NOW = Date.parse('2026-11-24T00:00:00Z');
  const AR = 'Authentication-Results: mx.google.com;\r\n       dkim=pass header.i=@sb075.parlakbulut.my.id header.s=ma;\r\n       spf=pass\r\n';
  const raw = (lu, ar) => (ar === undefined ? AR : ar) + (lu ? 'List-Unsubscribe: ' + lu + '\r\n' : '') +
                          'Subject: x\r\n\r\nbody\r\n';
  const fires = (addr, lu, ar, now) => ctx.fakeTldSender(addr, raw(lu, ar), now === undefined ? NOW : now) === true;

  check('the real fixture fires (From nsnvy.ymv, unsubscribe tW51Isf.ymv, DKIM for parlakbulut.my.id)',
        ctx.fakeTldSender('alert-143-23903@nsnvy.ymv', real, NOW) === true);
  check('collectSignals sets it on the real fixture', (function() {
    const m = phishMessage('mT18');
    m.getFrom = () => 'Cloud-Storage <alert-143-23903@nsnvy.ymv>';
    m.getSubject = () => 'Your Photos & Videos Are at Risk of Permanent Deletion!';
    m.getRawContent = () => real;
    // Freeze the clock (round 2): collectSignals passes Date.now(), and the signal abstains a year
    // after the snapshot, which would turn this check red by itself.
    const realFn = ctx.fakeTldSender;
    ctx.fakeTldSender = (f, r) => realFn(f, r, NOW);
    try {
      const sig = ctx.collectSignals(m);
      return sig !== null && sig.fakeTldSender === true;
    } finally { ctx.fakeTldSender = realFn; }
  })());
  check('baseline: fake From + fake unsubscribe host + unrelated DKIM fires',
        fires('a@x.ymv', '<http://u.qkx/LEAVE>'));
  // The review's false positives: self-hosted alerts carry no List-Unsubscribe.
  check('NAS alert on .lab with no List-Unsubscribe does not fire', !fires('nas@diskstation.lab', ''));
  check('Proxmox on .homelab with no List-Unsubscribe does not fire', !fires('root@pve.homelab', ''));
  check('AD mailing list on .intern with an unsubscribe on a REAL host does not fire',
        !fires('it@corp.intern', '<https://lists.example.com/u?x=1>'));
  check('one fake and one real unsubscribe host does not fire (EVERY host must be fake)',
        !fires('a@x.ymv', '<mailto:u@q.qkx>, <https://real.com/u>'));
  check('unsubscribe mailto on a fake host fires', fires('a@x.ymv', '<mailto:leave@q.qkx?subject=x>'));
  check('unsubscribe with no http/mailto entry does not fire', !fires('a@x.ymv', '<ftp://q.qkx/>'));
  check('a truncated unsubscribe entry (no closing >) is ignored, not guessed',
        !fires('a@x.ymv', '<http://q.qkx/very-long'));
  check('an IP-literal unsubscribe host abstains', !fires('a@x.ymv', '<http://10.0.0.1/u>'));
  check('aligned DKIM pass (new TLD, real sender) does not fire',
        !fires('news@email.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: mx.google.com; dkim=pass header.i=@email.brandnew header.s=s1\r\n'));
  check('aligned DKIM pass via header.d on the parent organisation does not fire',
        !fires('news@em.mail.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: mx.google.com; dkim=pass header.d=mail.brandnew\r\n'));
  check('aligned DKIM pass on a SIBLING subdomain does not fire (relaxed alignment)',
        !fires('hello@news.mail.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: m; dkim=pass header.i=@em.mail.brandnew\r\n'));
  check('header.i with + and _ in the local part still aligns',
        !fires('news@mail.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: m; dkim=pass header.i=first_last+tag@mail.brandnew\r\n'));
  check('a quoted header.i still aligns',
        !fires('news@mail.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: m; dkim=pass header.i="@mail.brandnew"\r\n'));
  // Round 2: self-hosted LIST mail unsubscribes at its own organisation.
  check('self-hosted GitLab on .intern (unsubscribe at its own host) does not fire',
        !fires('GitLab <gitlab@gitlab.corp.intern>', '<https://gitlab.corp.intern/-/sent_notifications/abc/unsubscribe>'));
  check('internal Mailman (lists.corp.intern, http + mailto) does not fire',
        !fires('Alice Example <alice@corp.intern>',
               '<https://lists.corp.intern/mailman/options/all>, <mailto:all-request@lists.corp.intern?subject=unsubscribe>'));
  check('homelab listmonk (list.family.lab) does not fire',
        !fires('Family News <news@family.lab>', '<https://list.family.lab/subscription/x>'));
  check('a real host in a SECOND List-Unsubscribe header does not fire',
        !fires('a@x.ymv', '<http://u.qkx/>\r\nList-Unsubscribe: <https://real.com/u>'));
  check('a real host past 200 characters of List-Unsubscribe does not fire',
        !fires('a@x.ymv', '<http://u.qkx/' + '\u{1F600}'.repeat(90) + '>, <https://real.com/u>'));
  check('a U+0085 before a host makes that entry malformed and skipped, as in Python (trimSpTab)',
        fires('a@x.ymv', '<http://u.qkx/>, <\u0085https://real.com/u>'));
  // Round 2: only an unambiguous From is judged.
  check('a display name holding an address abstains',
        !fires('no-reply@app.vendor.com (Madison <madison@clinic.ymv>)', '<http://u.qkx/>'));
  check('several mailboxes abstain', !fires('"A" <a@corp.com>, "B" <b@x.ymv>', '<http://u.qkx/>'));
  check('the comment form abstains', !fires('a@x.ymv (Cloud Storage)', '<http://u.qkx/>'));
  check('a display-name From with the fake address fires',
        fires('Cloud-Storage <alert-143-23903@nsnvy.ymv>', '<http://tW51Isf.ymv/LEAVE=To>'));
  check('aligned DKIM pass in a SECOND Authentication-Results header does not fire',
        !fires('news@email.brandnew', '<http://u.brandnew/x>',
               'Authentication-Results: a; dkim=fail header.d=x.com\r\nAuthentication-Results: b; dkim=pass header.i=news@email.brandnew\r\n'));
  check('aligned dkim=FAIL still fires (a domain that does not exist cannot pass)',
        fires('news@email.ymv', '<http://u.ymv/x>',
              'Authentication-Results: mx.google.com; dkim=fail header.d=email.ymv\r\n'));
  check('a domain that merely ENDS with the From domain text is not aligned',
        fires('a@x.ymv', '<http://u.ymv/>', 'Authentication-Results: m; dkim=pass header.d=evilx.ymv\r\n'));
  // The address.
  check('every IANA TLD is real (.com, .xyz, .my.id, .xn--p1ai)',
        !fires('a@x.com', '<http://u.qkx/>') && !fires('a@x.xyz', '<http://u.qkx/>') &&
        !fires('a@x.my.id', '<http://u.qkx/>') && !fires('a@x.xn--p1ai', '<http://u.qkx/>'));
  check('PRIVATE_TLDS abstain (.local, .corp, .example, .test)',
        ['local', 'corp', 'example', 'test'].every(t => !fires('a@x.' + t, '<http://u.' + t + '/>')));
  check('a dotless domain abstains', !fires('root@localhost', '<http://u.qkx/>'));
  check('an IP-literal From abstains', !fires('a@[1.2.3.4]', '<http://u.qkx/>'));
  check('a numeric last label abstains', !fires('a@1.2.3.4', '<http://u.qkx/>'));
  check('a non-ASCII TLD abstains', !fires('a@x.рф', '<http://u.qkx/>'));
  check('two @ in the address abstains', !fires('a@b@x.ymv', '<http://u.qkx/>'));
  check('an empty address abstains', !fires('', '<http://u.qkx/>'));
  check('a trailing dot on the From domain is stripped, still fake',
        fires('a@x.ymv.', '<http://u.qkx/>'));
  check('upper-case unsubscribe host is lower-cased', fires('a@x.ymv', '<HTTP://U.QKX/LEAVE>'));
  // Staleness fail-safe.
  const g = (name) => require('vm').runInContext(name, ctx);   // const globals are not ctx properties
  const snap = Date.parse(g('TLD_SNAPSHOT_DATE') + 'T00:00:00Z');
  check('the snapshot date parses', !isNaN(snap));
  check('fires 365 days after the snapshot', fires('a@x.ymv', '<http://u.qkx/>', undefined, snap + 365 * 86400000));
  check('abstains once the snapshot is over a year old',
        !fires('a@x.ymv', '<http://u.qkx/>', undefined, snap + 365 * 86400000 + 1));
  check('abstains before the snapshot date (clock wrong)', !fires('a@x.ymv', '<http://u.qkx/>', undefined, snap - 1));
  check('IANA_TLDS has the whole root zone (> 1400) and no private name',
        g('IANA_TLDS').length > 1400 && g('PRIVATE_TLDS').every(t => g('IANA_TLDS').indexOf(t) === -1));
  // Wiring.
  const alone = { clickbaitCount: 0, fakeTldSender: true };
  check('fakeTldSender alone is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false && ctx.getRuleFromSignals(alone).rule === 'NONE');
  check('fakeTldSender + fear is NOT an inbox conviction',
        ctx.makeVerdict({ clickbaitCount: 0, fakeTldSender: true, fearMongering: true }) === false);
  check('fakeTldSender corroborates a Gmail Spam verdict', ctx.hasCorroboratingSignal(alone) === true);
  check('FAKE_TLD_SENDER appears in the signals CSV', ctx.buildSignalsCsv(alone).indexOf('FAKE_TLD_SENDER') !== -1);
  check('fake-tld-sender appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('fake-tld-sender') !== -1);
  // Cost on sender-controlled headers.
  const t0 = Date.now();
  const huge = 'Authentication-Results: ' + 'dkim=pass header.d='.repeat(4000) + 'a'.repeat(60000) + '\r\n' +
               'List-Unsubscribe: ' + '<'.repeat(100000) + '\r\n\r\nx';
  ctx.fakeTldSender('a@x.ymv', huge, NOW);
  check('a 220 KB hostile header block stays fast (< 1 s)', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');
  // Round 3: the From trim was a backtracking regex, 5.7 s on this input.
  const t1 = Date.now();
  ctx.fakeTldSender('x' + ' '.repeat(100000) + 'y', raw('<http://u.qkx/>'), NOW);
  ctx.fakeTldSender('x' + '\n'.repeat(100000) + 'y', raw('<http://u.qkx/>'), NOW);
  check('a 100K From with an interior whitespace run stays fast (< 200 ms)', Date.now() - t1 < 200, (Date.now() - t1) + ' ms');
  check('the From is still trimmed of CR/LF/space/tab at both ends',
        fires('\r\n\t Cloud <a@x.ymv> \t\r\n', '<http://u.qkx/>'));
}

// ── Signal 19: gamblingPromo (v6.121.0) ─────────────────────────────────
// The direct table is tests/gambling_promo_cases.json; the Python suite runs the same rows
// through its mirror.
{
  console.log('\n=== Signal 19: gamblingPromo ===');
  const ctx = makeCtx();
  const fs = require('fs');
  const path = require('path');
  const P = ctx.GAMBLING_PROMO_PATTERNS || vm.runInContext('GAMBLING_PROMO_PATTERNS', ctx);
  const isPromo = (t) => { const n = ctx.normalizeAdText(t); return P[0].test(n) && P[1].test(n); };
  const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'gambling_promo_cases.json'), 'utf8'));
  for (const [txt, want, why] of cases) check('direct: ' + why, isPromo(txt) === want, JSON.stringify(txt));
  check('the table has both outcomes', cases.some(c => c[1]) && cases.some(c => !c[1]));

  const sigFor = (plain, html) => {
    const m = phishMessage('mT19');
    m.getFrom = () => 'ForYou@bonus-elsewhere.example';
    m.getSubject = () => 'Test - • Act Fast, Win Big';
    m.getPlainBody = () => plain;
    m.getBody = () => html;
    m.getRawContent = () => 'Subject: x\r\n\r\n' + html;
    return ctx.collectSignals(m);
  };
  const OFFER = '50 free spins on Sweet Bonanza with code PROMOCODE. 15x wagering within 2 weeks.';
  check('collectSignals: the offer in the plain body fires', sigFor(OFFER, '<p>x</p>').gamblingPromo === true);
  check('collectSignals: the offer only in the HTML fires',
        sigFor('', '<td>50 <b>free spins</b></td><td>15x wagering</td>').gamblingPromo === true);
  check('collectSignals: the offer without terms does not fire',
        sigFor('50 free spins on Sweet Bonanza.', '<p>50 free spins</p>').gamblingPromo === false);
  check('collectSignals: offer in one view, terms only in the other, does not fire',
        sigFor('50 free spins', '<p>15x wagering</p>').gamblingPromo === false);

  // Wiring: corroboration only.
  const alone = { clickbaitCount: 0, gamblingPromo: true };
  check('gamblingPromo alone is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false && ctx.getRuleFromSignals(alone).rule === 'NONE');
  check('gamblingPromo + bulk is NOT an inbox conviction',
        ctx.makeVerdict({ clickbaitCount: 0, gamblingPromo: true, bulkEmailService: true }) === false);
  check('gamblingPromo corroborates a Gmail Spam verdict', ctx.hasCorroboratingSignal(alone) === true);
  check('GAMBLING_PROMO appears in the signals CSV', ctx.buildSignalsCsv(alone).indexOf('GAMBLING_PROMO') !== -1);
  check('gambling-promo appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('gambling-promo') !== -1);
  const sf = fs.readFileSync(path.join(__dirname, '..', 'src', 'SpamFolder.gs'), 'utf8');
  check('the Spam-folder review gates gamblingPromo on sender history (like Rules 13/14)',
        /signals\.gamblingPromo \|\|/.test(sf) && /gamblingPromo: false, accountReviewLure: false \}\)\) &&\s*senderHistoryGate\(message\) !== false/.test(sf));

  // Cost on sender-controlled text, capped at maxRawScanChars by normalizeAdText.
  for (const [label, s] of [
    ['digits', '1'.repeat(100000)],
    ['digit-space runs', '1 '.repeat(50000)],
    ['no-deposit prefix', 'no '.repeat(33000)],
    ['free prefix', 'free '.repeat(20000) + 'x wager'],
    ['wager prefix', 'wager '.repeat(16000)]]) {
    const t0 = Date.now();
    isPromo(s);
    check('100 KB of ' + label + ' stays fast (< 200 ms)', Date.now() - t0 < 200, (Date.now() - t0) + ' ms');
  }
}

// ── Signal 20: accountReviewLure (v6.122.0) ─────────────────────────────
// Every row of the shared table runs through the shipped collectSignals(), once as the plain
// body and once as HTML only; the Python suite runs the same rows through its mirror.
{
  console.log('\n=== Signal 20: accountReviewLure ===');
  const ctx = makeCtx();
  const fs = require('fs');
  const path = require('path');
  const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'account_review_cases.json'), 'utf8'));
  const fires = (name, host, plain, html) => {
    const m = phishMessage('mT20');
    m.getFrom = () => '"' + name + '" <info@' + host + '>';
    m.getSubject = () => 'Let\u2019s get you back in';
    m.getPlainBody = () => plain;
    m.getBody = () => html;
    m.getRawContent = () => 'Subject: x\r\n\r\n' + html;
    return ctx.collectSignals(m).accountReviewLure;
  };
  for (const [name, host, txt, want, why] of cases) {
    check('plain: ' + why, fires(name, host, txt, '<p>x</p>') === want, JSON.stringify(txt));
    check('html: ' + why, fires(name, host, 'x', '<div>' + txt + '</div>') === want, JSON.stringify(txt));
  }
  check('the table has both outcomes', cases.some(c => c[3]) && cases.some(c => !c[3]));
  check('the ask in one view and the copyright only in the other does not fire',
        fires('Trust Info', 'x.example', 'Confirm your wallet.', '<p>\u00a9 2026 Trust Wallet.</p>') === false);

  const alone = { clickbaitCount: 0, accountReviewLure: true };
  check('accountReviewLure (+ bulk) is NOT an inbox conviction',
        ctx.makeVerdict(alone) === false && ctx.getRuleFromSignals(alone).rule === 'NONE' &&
        ctx.makeVerdict({ clickbaitCount: 0, accountReviewLure: true, bulkEmailService: true }) === false);
  check('accountReviewLure corroborates a Gmail Spam verdict', ctx.hasCorroboratingSignal(alone) === true);
  check('ACCOUNT_REVIEW_LURE appears in the signals CSV',
        ctx.buildSignalsCsv(alone).indexOf('ACCOUNT_REVIEW_LURE') !== -1);
  check('account-review-lure appears in the Spam-folder description',
        ctx.describeSignals(alone).indexOf('account-review-lure') !== -1);
  const sf = fs.readFileSync(path.join(__dirname, '..', 'src', 'SpamFolder.gs'), 'utf8');
  check('the Spam-folder review gates accountReviewLure on sender history',
        /signals\.accountReviewLure\) &&/.test(sf) &&
        /accountReviewLure: false \}\)\) &&\s*senderHistoryGate\(message\) !== false/.test(sf));

  for (const [label, s] of [['copyright', 'copyright 2026 '.repeat(6600)], ['confirm your', 'confirm your '.repeat(7600)],
                            ['routine', 'routine security '.repeat(5800)], ['angles', '<'.repeat(100000)]]) {
    const t0 = Date.now();
    fires('Trust Info#59664', 'x.example', s, s);
    check('100 KB of ' + label + ' stays fast (< 1 s for all signals)', Date.now() - t0 < 1000, (Date.now() - t0) + ' ms');
  }
}

// ── Direct tables for the v6.110/v6.112 helpers (indirect coverage alone hid edge cases) ──
{
  console.log('\n=== helper tables: isUnknownTld, dmarcPassFor, userLabelSearchTerm, labelHistoryRefused ===');
  const c = makeCtx();
  [['x.ymv', true, 'invented TLD'], ['x.ymv.', true, 'trailing dot stripped'], ['X.YMV', true, 'case-folded'],
   ['x.com', false, 'IANA TLD'], ['x.xn--p1ai', false, 'IANA IDN TLD (punycode)'], ['x.xn--zzzz', true, 'unknown punycode TLD'],
   ['x.local', false, 'PRIVATE_TLDS'], ['x.example', false, 'reserved'], ['localhost', false, 'dotless'],
   ['1.2.3.4', false, 'numeric label'], ['x.рф', false, 'non-ASCII label'], ['x.a', false, 'one-letter label'],
   ['', false, 'empty'], ['.ymv', false, 'no name before the dot']
  ].forEach(([h, want, why]) => check('isUnknownTld ' + JSON.stringify(h) + ' -> ' + want + ' (' + why + ')', c.isUnknownTld(h) === want));

  const AR = 'Authentication-Results: mx.google.com;\r\n       dkim=pass header.i=@a.example;\r\n       dmarc=pass (p=NONE) header.from=';
  [[AR + 'betakit.example\r\n\r\nb', 'betakit.example', true, 'Gmail header, exact domain'],
   [AR + 'betakit.example\r\n\r\nb', 'mail.betakit.example', true, 'parent alignment'],
   [AR + 'mail.betakit.example\r\n\r\nb', 'betakit.example', false, 'a child never vouches for its parent'],
   [AR + 'notbetakit.example\r\n\r\nb', 'betakit.example', false, 'suffix text is not alignment'],
   ['ARC-Authentication-Results: i=1; dmarc=pass header.from=betakit.example\r\n' + AR + 'other.example\r\n\r\nb',
    'betakit.example', false, 'ARC lines are skipped; Gmail\'s header decides'],
   ['Authentication-Results: mx.google.com; dmarc=pass header.from="betakit.example"\r\n\r\nb', 'betakit.example', true, 'quoted value'],
   ['Authentication-Results: mx.google.com; dmarc=fail header.from=betakit.example\r\n\r\nb', 'betakit.example', false, 'dmarc=fail'],
   ['Subject: x\r\n\r\nAuthentication-Results: x; dmarc=pass header.from=betakit.example', 'betakit.example', false, 'a body line is not a header'],
   ['', 'betakit.example', false, 'no raw content']
  ].forEach(([raw, dom, want, why]) => check('dmarcPassFor: ' + why, c.dmarcPassFor(raw, dom) === want));

  [['Reading', 'label:reading'], ['Career/Old Work', 'label:career-old-work'], ['Home/423 Quilchena', 'label:home-423-quilchena'],
   ['a_b.c-d', 'label:a_b.c-d'], ['R&D', null], ['Café', null], ['', null]
  ].forEach(([n, want]) => check('userLabelSearchTerm ' + JSON.stringify(n) + ' -> ' + want, c.userLabelSearchTerm(n) === want));

  [['mail.beehiiv.com', true], ['beehiiv.com', true], ['notbeehiiv.com', false], ['beehiiv.com.evil.example', false],
   ['email.shopify.com', true], ['gmail.com', true], ['foolsubs.com', true], ['betakit.com', false]
  ].forEach(([d, want]) => check('labelHistoryRefused ' + d + ' -> ' + want, c.labelHistoryRefused(d) === want));

  // v6.118.0: isSharedSenderHost is labelHistoryRefused WITHOUT the publisher list.
  [['mail.beehiiv.com', true], ['gmail.com', true], ['x.onmicrosoft.com', true], ['email.cyberimpact.com', true],
   ['foolsubs.com', false], ['notbeehiiv.com', false], ['careergrowthprogress.com', false], ['', false]
  ].forEach(([d, want]) => check('isSharedSenderHost ' + JSON.stringify(d) + ' -> ' + want, c.isSharedSenderHost(d) === want));
  [['a.b.example.com', 'example.com'], ['example.co.uk', 'example.co.uk'], ['mail.example.co.uk', 'example.co.uk'],
   ['career-growth.co', 'career-growth.co'], ['x.career-growth.co', 'career-growth.co'], ['example', 'example'], ['', '']
  ].forEach(([h, want]) => check('registrableRoot ' + JSON.stringify(h) + ' -> ' + want, c.registrableRoot(h) === want));
}

// ── Signal 15 BURNER shape (v6.118.0): a blacklisted Reply-To brand behind a throwaway sending domain ──
{
  console.log('\n=== Signal 15 / Rule 12 burner shape (v6.118.0) ===');
  const ctx = makeCtx();
  const LU = 'List-Unsubscribe: <https://stats.sender.net/trx_unsubscribe/x>';
  const bmsg = (o) => {
    const m = phishMessage('mB15');
    m.getFrom = () => o.from;
    m.getSubject = () => 'Alex, a note about your initiative';
    m.getRawContent = () => (o.reply ? o.reply + '\r\n' : '') + (o.lu === false ? '' : LU + '\r\n') + '\r\nhi';
    m.getPlainBody = () => 'hello';
    m.getBody = () => '<p>hello</p>';
    return m;
  };
  const bfires = (o) => ctx.collectSignals(bmsg(o)).blacklistedRelayIdentity === true;
  const SAM = 'Sam Oke <samoke@careergrowthprogress.com>', RT = 'Reply-To: Sam Oke <sam@career-growth.co>';
  const BARE = 'Reply-To: sam@career-growth.co';
  [[{ from: SAM, reply: RT }, true, 'the miss (burner also blacklisted)'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: RT }, true, 'a rotated burner that is NOT listed'],
   [{ from: 'Sam Oke <sam@growthpathmentor.com>', reply: RT }, true, 'a burner that does not extend the brand'],
   [{ from: 'Sam Oke <sam@careergrowth.net>', reply: RT }, true, 'TLD-only rotation'],
   [{ from: '"Sam  Oke" <sam@careergrowthhq.com>', reply: 'Reply-To: "sam oke" <SAM@CAREER-GROWTH.CO>' }, true, 'persona compared as letters, case-folded'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: 'Reply-To: a@decoy.com, Sam Oke <sam@career-growth.co>' }, true, 'a bare decoy first'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: RT, lu: false }, false, 'no List-Unsubscribe: person-to-person shape'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: BARE }, false, 'KNOWN GAP: no Reply-To name'],
   [{ from: 'Jo Lee <jo@careergrowthhq.com>', reply: RT }, false, 'KNOWN GAP: a different name on the Reply-To'],
   [{ from: 'Sam <sam@careergrowthhq.com>', reply: 'Reply-To: Sam <sam@career-growth.co>' }, false, 'persona under 4 letters'],
   [{ from: 'Sam Oke <pat@gmail.com>', reply: RT }, false, 'free mail From (a forward or a list)'],
   [{ from: 'Sam Oke <list@mail.beehiiv.com>', reply: RT }, false, 'shared sending host'],
   [{ from: 'Sam Oke <sam@news.career-growth.co>', reply: RT }, false, 'same registrable root'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: 'Reply-To: Sam Oke <sam@career-growth.com>' }, false, 'Reply-To brand not listed'],
   [{ from: 'Disney+ <news@disneyplus.com>', reply: 'Reply-To: Disney+ <help@disney.com>' }, false, 'legitimate sub-brand pair (unlisted)'],
   [{ from: 'Sam Oke <sam@careergrowthhq.com>', reply: 'Reply-To: Sam Oke <sam@x.investorplace.com>' }, false, 'dotless entry (investorplace) never counts'],
   // Review round 2: mail ABOUT a listed mill, from a platform. None carries the brand's persona.
   [{ from: 'Stripe <receipts+acct_1Abc@stripe.com>', reply: 'Reply-To: support@monevex.com' }, false, 'R2: Stripe receipt'],
   [{ from: 'Paddle <help@paddle.com>', reply: 'Reply-To: Sharp Edge Lab <billing@sharpedgelab.com>' }, false, 'R2: Paddle refund'],
   [{ from: 'Monevex Support <support@monevex.zohodesk.com>', reply: 'Reply-To: support@monevex.com' }, false, 'R2: help-desk reply'],
   [{ from: 'Calendly <notifications@calendly.com>', reply: 'Reply-To: Sam Oke <sam@career-growth.co>' }, false, 'R2: Calendly booking'],
   [{ from: 'Wix Forms <no-reply@crm.wix.com>', reply: 'Reply-To: Sam Oke <sam@career-growth.co>' }, false, 'R2: contact-form notice'],
   [{ from: 'Sam Oke via Jobs-L <jobs-l@lists.university.edu>', reply: RT }, false, 'R2: Mailman list on its own domain'],
   [{ from: 'FinCon <hello@fincon.com>', reply: 'Reply-To: events@fincon.com, partners@monevex.com' }, false, 'R2: co-send'],
  ].forEach(([o, want, why]) => check('burner: ' + why + ' -> ' + want, bfires(o) === want));
  {
    // Review round 2: a RUNTIME entry must never widen to "any mail replying to it".
    const c = makeCtx({ props: { SUSPICIOUS_DOMAINS: JSON.stringify(['acme-burner-test.com']) } });
    const m = bmsg({ from: 'Dana Lee <news@devsummit.io>', reply: 'Reply-To: Dana Lee <speakers@acme-burner-test.com>' });
    check('burner: a runtime blacklist entry is NOT read (source entries only)',
          c.getCachedBlacklist().indexOf('acme-burner-test.com') !== -1 && c.collectSignals(m).blacklistedRelayIdentity === false,
          JSON.stringify(c.getCachedBlacklist().slice(-2)));
  }
  [['Sam Oke <sam@x.co>', 'samoke'], ['"Oke, Sam" <sam@x.co>', 'okesam'], ['sam@x.co', ''], ['<sam@x.co>', ''],
   ['Sam Oke <sam@x.co>, a@b.c', 'samoke'], ['Zoë Ångström <z@x.se>', 'zongstrm'], ['山田 <y@x.jp>', ''], ['', ''], [null, '']
  ].forEach(([v, want]) => check('personaNameKey ' + JSON.stringify(v) + ' -> ' + want, ctx.personaNameKey(v) === want));
  const v = ctx.analyzeMessage(bmsg({ from: 'Sam Oke <sam@careergrowthhq.com>', reply: RT }));
  check('a rotated burner is convicted as Rule 12', v.isSpam === true && ctx.getRuleFromSignals(v.signals).rule === 'Rule 12',
        JSON.stringify({ s: v.isSpam, r: ctx.getRuleFromSignals(v.signals).rule }));
}

// ── Rule 14 history: mail the user FILED under their own label (v6.112.0, PR #41 review) ──
{
  console.log('\n=== label history (senderHasUserLabelHistory) ===');
  const vm = require('vm');
  const DAY = 24 * 3600 * 1000;
  const GMAIL_AR = (dom) => 'Authentication-Results: mx.google.com;\r\n       dkim=pass header.i=@' + dom +
                            ';\r\n       dmarc=pass (p=REJECT) header.from=' + dom + '\r\n';
  const judged = (from, ar) => ({ getId: () => 'judged', getFrom: () => from,
    getRawContent: () => (ar === undefined ? GMAIL_AR('betakit.example') : ar) + 'Subject: x\r\n\r\nbody' });
  const msg = (id, from, ageDays) => ({ getId: () => id, getFrom: () => from,
    getDate: () => new Date(Date.now() - ageDays * DAY) });
  const label = n => ({ getName: () => n });
  function setup(o) {
    o = o || {};
    const c = makeCtx();
    const qs = [];
    c.GmailApp.getUserLabels = () => (o.labels || ['Reading', 'Career/Old Work', 'SpamChecked', 'SuspectedSpam', 'R&D'])
      .map(label);
    const threads = (o.threads || []).map(t => ({ __messages: t.msgs, getLabels: () => t.labels.map(label) }));
    c.GmailApp.search = q => { qs.push(q); return threads; };
    c.GmailApp.getMessagesForThreads = ts => ts.map(t => t.__messages);
    if (o.budget !== undefined) vm.runInContext('historyLookups = HISTORY_LOOKUP_BUDGET - ' + o.budget, c);
    return { c, qs };
  }
  const BK = 'Alex Riehl <alex.riehl@betakit.example>';
  const two = [{ labels: ['Reading', 'SpamChecked'], msgs: [msg('a', 'BetaKit <newsletter@betakit.example>', 10)] },
               { labels: ['Reading'], msgs: [msg('b', 'BetaKit <newsletter@betakit.example>', 20)] }];
  const run = (o, from, ar, dom) => { const r = setup(o); r.v = r.c.senderHasUserLabelHistory(dom || 'betakit.example', judged(from || BK, ar)); return r; };

  check('the BetaKit case: a new author, two issues filed under Reading on different days -> history',
        run({ threads: two }).v === true);
  check('ONE filed message is not enough (a filter may have labelled the mill\'s first mail)',
        run({ threads: two.slice(0, 1) }).v === false);
  check('two filed messages on the SAME day are not enough',
        run({ threads: [{ labels: ['Reading'], msgs: [msg('a', 'B <n@betakit.example>', 10), msg('b', 'B <n@betakit.example>', 10)] }] }).v === false);
  check('mail carrying only the script\'s SpamChecked label is not filed',
        run({ threads: two.map(t => ({ labels: ['SpamChecked'], msgs: t.msgs })) }).v === false);
  check('a message under 2 days old does not count',
        run({ threads: [two[0], { labels: ['Reading'], msgs: [msg('b', 'B <n@betakit.example>', 1)] }] }).v === false);
  check('the judged message is never its own history',
        run({ threads: [two[0], { labels: ['Reading'], msgs: [msg('judged', 'B <n@betakit.example>', 20)] }] }).v === false);
  check('a filed message from ANOTHER host in the thread does not count',
        run({ threads: [two[0], { labels: ['Reading'], msgs: [msg('b', 'B <n@notbetakit.example>', 20)] }] }).v === false);
  // DMARC.
  let r = run({ threads: two }, BK, '');
  check('no Authentication-Results: no label history, and no lookup spent', r.v === false && r.qs.length === 0);
  check('DMARC pass for a DIFFERENT domain does not count', run({ threads: two }, BK, GMAIL_AR('mill.example')).v === false);
  check('a forged dmarc=pass BELOW Gmail\'s failing header does not count',
        run({ threads: two }, BK, 'Authentication-Results: mx.google.com; dmarc=fail header.from=betakit.example\r\n' +
                                  GMAIL_AR('betakit.example')).v === false);
  check('DMARC pass on the parent domain aligns for a subdomain sender',
        run({ threads: [{ labels: ['Reading'], msgs: [msg('a', 'B <n@mail.betakit.example>', 10)] },
                        { labels: ['Reading'], msgs: [msg('b', 'B <n@mail.betakit.example>', 20)] }] },
            'B <x@mail.betakit.example>', GMAIL_AR('betakit.example'), 'mail.betakit.example').v === true);
  // Refused hosts: checked before any lookup.
  r = run({ threads: two }, 'N <x@mail.beehiiv.com>', GMAIL_AR('mail.beehiiv.com'), 'mail.beehiiv.com');
  check('a shared sending service (mail.beehiiv.com, suffix match) never gets label history, no lookup spent',
        r.v === false && r.qs.length === 0);
  check('Motley Fool and Stockhouse stay deletable (owner, 2026-11-24)',
        ['foolsubs.com', 'fool.com', 'stockhouse.com', 'e.onlineinvestingdaily.com', 'email.shopify.com', 'gmail.com'].every(d => {
          const filed = [{ labels: ['Reading'], msgs: [msg('a', 'N <n@' + d + '>', 10)] },
                         { labels: ['Reading'], msgs: [msg('b', 'N <n@' + d + '>', 20)] }];
          const x = run({ threads: filed }, 'N <x@' + d + '>', GMAIL_AR(d), d);
          return x.v === false && x.qs.length === 0;
        }));
  // The query.
  r = run({ threads: two });
  check('the query names the user\'s own labels, hyphenated, and never SpamChecked / SuspectedSpam',
        r.qs.length === 1 && /\{label:reading label:career-old-work\}/.test(r.qs[0]) &&
        !/label:spamchecked|label:suspectedspam/.test(r.qs[0]), r.qs[0]);
  check('a label name with other characters (R&D) is left out, not guessed', !/r&d|label:r-d/.test(r.qs[0]));
  check('the query looks back 5 years, and excludes spam/trash', /newer_than:5y/.test(r.qs[0]) && /-in:spam -in:trash/.test(r.qs[0]));
  // Round 2: BetaKit's three filed issues are ~18 months old (2025-04/05).
  const old = d => ({ labels: ['Reading'], msgs: [msg('o' + d, 'BetaKit <newsletter@betakit.example>', d)] });
  check('the real BetaKit shape: three filed issues ~550 days old -> history',
        run({ threads: [old(551), old(565), old(580)] }).v === true);
  check('two filed issues, both older than a year -> no history',
        run({ threads: [old(551), old(565)] }).v === false);
  check('two filed issues, one within the last year -> history',
        run({ threads: [old(40), old(565)] }).v === true);
  check('the answer is cached (no second lookup)',
        r.c.senderHasUserLabelHistory('betakit.example', judged(BK)) === true && r.qs.length === 1);
  check('an exhausted lookup budget answers null (not convicted, retried)', run({ threads: two, budget: 0 }).v === null);
  check('no user labels at all: no search, no history', (() => { const x = setup({ labels: ['SpamChecked'] });
        return x.c.senderHasUserLabelHistory('betakit.example', judged(BK)) === false && x.qs.length === 0; })());
  check('scriptOwnLabels is exactly the six labels the script applies',
        makeCtx().scriptOwnLabels().slice().sort().join(',') ===
        ['Phishing', 'SpamChecked', 'SpamDetectorPurge', 'SpamMissed', 'SpamRestored', 'SuspectedSpam'].sort().join(','));
  check('the lookup budget is 9 (three lookups per new sender)', vm.runInContext('HISTORY_LOOKUP_BUDGET', makeCtx()) === 9);
  // Wired into the gate, last.
  const g = setup({ threads: two });
  g.c.props[g.c.historyCacheKey('alex.riehl@betakit.example')] = 'N:' + Date.now();
  g.c.senderHasNamedDomainHistory = () => false;
  const gm = Object.assign(judged(BK), { getFrom: () => BK });
  check('senderHistoryGate returns true through label history when address and name say no',
        g.c.senderHistoryGate(gm) === true);
  g.c.senderHasNamedDomainHistory = () => null;
  check('...and a null from the name lookup stays null (label history is not asked)',
        g.c.senderHistoryGate(gm) === null);
}

{
  console.log('\n=== scriptVersion (run_now.py guard) ===');
  const ctx = makeCtx();
  check('scriptVersion() returns SCRIPT_VERSION', ctx.scriptVersion() === require('vm').runInContext('SCRIPT_VERSION', ctx));
}

console.log('\n' + '='.repeat(70));
console.log(failures === 0
  ? '✅ DISPOSITION TESTS PASSED (' + passed + ' assertions)'
  : '❌ DISPOSITION TESTS FAILED: ' + failures + ' of ' + (passed + failures));
process.exit(failures === 0 ? 0 : 1);

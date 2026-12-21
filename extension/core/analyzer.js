// analyzer.js: combines the warning signs into one answer.
//
// analyze(input) takes the evidence described in docs/interfaces.md
// (an email, a webpage, or a clicked link) and returns the result described
// there: a verdict, specific reasons, and what the person should do.
// It never throws: if anything goes wrong, the verdict is "unknown".
// It runs on this computer, instantly, so a click can be held or let through
// in the same moment it happens.
//
// Remote lookups (asking a threat service about an address) are slow and
// happen elsewhere. Their answer comes back in through analyze(input, { lookup }),
// and whenToLookUp(result) says whether a click must wait for one.
// See "Remote lookups" in docs/interfaces.md.
//
//   url-normalizer.js  reads addresses safely
//   url-rules.js       where a link really goes
//   domain-rules.js    company names versus official websites
//   text-rules.js      scam wording
//   risk-policy.js     how much each sign counts, and what to do about it
//   explanations.js    plain words for each sign

(function () {
  'use strict';
  const core = globalThis.GranblockCore = globalThis.GranblockCore || {};
  if (typeof require !== 'undefined') {
    for (const [name, file] of [['urlNormalizer', './url-normalizer.js'], ['domainRules', './domain-rules.js'], ['urlRules', './url-rules.js'],
      ['textRules', './text-rules.js'], ['riskPolicy', './risk-policy.js'], ['explanations', './explanations.js'], ['paymentRules', './payment-rules.js'], ['costRules', './cost-rules.js']]) {
      if (!core[name]) require(file);
    }
  }
  const { normalizeUrl, parseUrl, sameSite, findDomainInText, registrableDomain } = core.urlNormalizer;
  const urlRules = core.urlRules;
  const domainRules = core.domainRules;
  const textRules = core.textRules;
  const { keepText, decide } = core.riskPolicy;
  const { explain } = core.explanations;

  const SCHEMA_VERSION = 1;
  // How much page text is read. Scanners add text that appears later (pop-ups)
  // to the END, so this must be big enough to reach it on long pages.
  const MAX_TEXT = 50000;
  const UNKNOWN = Object.freeze({ schemaVersion: SCHEMA_VERSION, verdict: 'unknown', reasons: [], recommendedAction: 'NONE', evidence: [] });

  // All the address checks for one link.
  function checkLinkAddress(text, parsed) {
    if (!parsed.ok || !parsed.isWeb) return [];
    const findings = [
      ...urlRules.checkAddress(parsed, 'link'),
      ...domainRules.checkAddress(parsed.hostname, 'link'),
      ...urlRules.checkSignInLink(text, parsed),
    ];
    const shown = urlRules.checkShownDestination(text, parsed);
    // Through an email service or ad network we can't see where the link ends
    // up, so we can't compare it with company names. The other checks still count.
    if (domainRules.serviceKind(parsed.hostname)) {
      for (const f of shown) Object.assign(f.data, { variant: 'via_service', service: registrableDomain(parsed.hostname) });
      findings.push(...shown);
      return findings;
    }
    findings.push(...shown);
    // The link's words name a company (but no website), and the address isn't that company's.
    if (!shown.length && !findDomainInText(text)) findings.push(...domainRules.checkNamedBrand(text, parsed.hostname, 'link_text'));
    return findings;
  }

  // Codes that mean "the message asks for money, details, or account action".
  const ASKS = new Set(['PAYMENT_DEMAND', 'PAYMENT_METHOD_REQUEST', 'PAY_TO_CLAIM', 'PERSONAL_INFO_REQUEST', 'ACCOUNT_PROBLEM_CLAIM', 'THREAT_OF_CONSEQUENCES',
    'MOVE_MONEY_TO_SAFETY', 'COURIER_PICKUP', 'CRYPTO_ATM', 'COACHED_TO_LIE']);

  function evaluateEmail(input) {
    const ctx = input.context || {};
    const text = (input.visibleText || '').slice(0, MAX_TEXT);
    const findings = [];
    const links = (input.links || []).map(link => {
      const parsed = normalizeUrl(link.url);
      const linkFindings = checkLinkAddress(link.text || '', parsed);
      findings.push(...linkFindings);
      const host = parsed.ok && parsed.isWeb ? parsed.host : '';
      return { text: link.text || '', href: link.url, host, service: host ? domainRules.serviceKind(parsed.hostname) : '', findings: linkFindings };
    });
    // Who it claims to be, judged by what KIND of message it is: a company name
    // on someone else's address matters in an account alert, much less in a newsletter.
    const kind = textRules.messageKind(ctx.subject, text);
    findings.push(...domainRules.checkSender(ctx.senderName, ctx.senderEmail, kind));
    const claimed = domainRules.brandNamedIn(ctx.senderName) || domainRules.brandNamedIn(ctx.subject);
    findings.push(...domainRules.checkMessageLinks(claimed, links, kind));

    // The wording, in context (riskPolicy.keepText).
    const all = `${ctx.subject || ''}\n${text}`;
    const sender = domainRules.officialSender(ctx.senderEmail);
    const readable = links.filter(l => l.host && !l.service);
    const officialSource = !!sender && readable.length > 0 &&
      readable.every(l => domainRules.isOfficialFor(normalizeUrl(l.href).hostname, sender));
    const rawWording = textRules.checkEmailText(all);
    const wording = keepText(rawWording, findings, 'email', textRules.looksLikeScamAdvice(all), { marketing: kind === 'marketing', officialSource });
    findings.push(...wording);
    findings.push(...domainRules.checkAgencyEmail(ctx.senderName, ctx.subject, wording.some(f => ASKS.has(f.code))));
    return { findings, links, kind };
  }

  function evaluateLink(input) {
    const ctx = input.context || {};
    const link = (input.links || [])[0] || { text: '', url: '' };
    const page = parseUrl(input.pageUrl || '');
    const parsed = normalizeUrl(link.url, page.ok && page.isWeb ? page.href : undefined);
    // Nothing we can check (no link, or not a web address): "unknown", never "no warning signs".
    if (!parsed.ok || !parsed.isWeb) return { findings: [], host: '', incomplete: true };
    const { hostname, host } = parsed;

    // Moving around inside the same website is the page check's job, not ours.
    if (page.ok && page.isWeb && sameSite(page.hostname, hostname) && !urlRules.knownThreat(parsed)) {
      return { findings: [], host, sameSite: true };
    }

    const other = checkLinkAddress(link.text || '', parsed);
    const surrounding = ctx.surroundingResult || {};
    if (surrounding.recommendedAction === 'GO_BACK') {
      other.push({ code: 'INSIDE_SCAM_EMAIL', subject: 'link', data: { host }, evidence: { kind: 'url', value: parsed.href } });
    }

    // What the link and the ad around it promise. A link to a company's real
    // website is trusted here: a real bank can say "your card is blocked".
    const derived = [];
    let text = [];
    if (!domainRules.officialBrandFor(hostname)) {
      const offerText = `${link.text || ''}\n${ctx.nearbyText || ''}`;
      const raw = textRules.checkWebText(offerText);
      const advice = textRules.looksLikeScamAdvice(offerText);
      text = keepText(raw, other, 'link', advice);
      // Inside something recognized as an ad (context.inAd), "you won, claim it" with a claim
      // button to a website we can't tie to the company IS the two-part story: the prize, and
      // the "claim it over there". (Real prize ads from a company go to its own website, which
      // is trusted above and never gets here.)
      if (!text.length && ctx.inAd && !advice && raw.some(f => f.code === 'PRIZE_CLAIM')) text = raw;
      if (text.length) {
        // A real ad's click usually goes through an ad network first: we can't
        // compare the company in the ad with an address we can't see.
        const service = domainRules.serviceKind(hostname);
        const mismatch = service ? [] : domainRules.checkNamedBrand(offerText, hostname, 'offer');
        if (mismatch.length) derived.push(...mismatch);
        else if (text.some(f => f.code === 'PRIZE_CLAIM' || f.code === 'PAY_TO_CLAIM')) {
          derived.push({ code: 'UNVERIFIED_PRIZE_CLAIM', subject: 'link', data: { host, service: service ? registrableDomain(hostname) : '', inAd: !!ctx.inAd }, evidence: { kind: 'url', value: parsed.href } });
        }
      }
    }
    return { findings: [...other, ...text, ...derived], host, flags: other };
  }

  function evaluatePage(input) {
    const ctx = input.context || {};
    const page = parseUrl(input.pageUrl || '');
    if (!page.ok || !page.isWeb) return { findings: [], host: '', incomplete: true };
    const { hostname, host } = page;
    // The company's real website.
    if (domainRules.officialBrandFor(hostname) && !urlRules.knownThreat(page)) return { findings: [], host };

    const other = [
      ...urlRules.checkAddress(page, 'page'),
      ...domainRules.checkAddress(hostname, 'page'),
    ];

    const claim = `${input.pageTitle || ''}\n${(ctx.mainHeadings || []).join('\n')}`;
    // "hasPayment" is the name the page scanner on the other branch uses (integration checklist).
    const secretForms = (input.forms || []).filter(f => f.hasPassword || f.hasPaymentField || f.hasPayment);
    other.push(...domainRules.checkSignInPage(claim, hostname, secretForms.length > 0));
    if (!other.some(f => f.code === 'FAKE_SIGN_IN_PAGE')) other.push(...domainRules.checkImpersonatedPage(input.pageTitle, hostname));
    // Where the password or card number would be sent.
    other.push(...urlRules.checkSecretForms(page, secretForms));

    const pageText = `${claim}\n${(input.visibleText || '').slice(0, MAX_TEXT)}`;
    const text = keepText(textRules.checkWebText(pageText), other, 'webpage', textRules.looksLikeScamAdvice(pageText));
    return { findings: [...other, ...text], host, asksForSecrets: secretForms.length > 0 };
  }

  // The transaction check: someone is about to pay on this page (core/payment-rules.js).
  // A card box (context.trigger 'payment_field') rather than a button means "don't enter your card here".
  function evaluatePayment(input) {
    const page = parseUrl(input.pageUrl || '');
    if (!page.ok || !page.isWeb) return { findings: [], host: '', incomplete: true };
    // About to send money: the website is not the question (core/money-rules.js).
    if ((input.context || {}).trigger === 'money_move') {
      return { findings: core.moneyRules.checkMoneyMove(page, input), host: page.host, asksForSecrets: false };
    }
    const { findings, store } = core.paymentRules.checkPayment(page, input);
    return { findings, host: page.host, store, asksForSecrets: (input.context || {}).trigger === 'payment_field' };
  }

  // A remote lookup's answer, as a finding. Only a match adds anything:
  // "not on the list" never removes what we found here.
  //   lookup = { status: 'match' | 'no_match' | 'error', url, source: { name, trusted } }
  //   ('failed' is accepted as an older name for 'error'.)
  function lookupFindings(input, lookup) {
    if (!lookup || lookup.status !== 'match') return [];
    const parsed = parseUrl(lookup.url || '');
    const source = lookup.source || { name: 'unknown', trusted: false };
    return [{
      code: 'KNOWN_THREAT',
      subject: input.source === 'webpage' || input.source === 'payment' ? 'page' : 'link',
      data: { host: parsed.ok ? parsed.host : lookup.url, trusted: !!source.trusted, source: source.name, remote: true },
      evidence: { kind: 'url', value: parsed.ok ? parsed.href : String(lookup.url) },
    }];
  }

  // The full decision, with the details tests and older callers need.
  function evaluate(input, options = {}) {
    let evaluation;
    if (input.source === 'email') evaluation = evaluateEmail(input);
    else if (input.source === 'link') evaluation = evaluateLink(input);
    else if (input.source === 'webpage') evaluation = evaluatePage(input);
    else if (input.source === 'payment') evaluation = evaluatePayment(input);
    else throw new Error(`unknown source: ${input.source}`);
    const findings = [...evaluation.findings, ...lookupFindings(input, options.lookup)];
    return { ...evaluation, decision: decide(findings, input.source, { asksForSecrets: !!evaluation.asksForSecrets }) };
  }

  // Should the browser ask a remote threat service before opening this?
  //   'not_needed'      the answer is already clear (blocked, or the person is being stopped)
  //   'before_opening'  there are warning signs: hold the click and show "checking"
  //                     until the answer comes back. Never let it open just because
  //                     the check is slow.
  //   'optional'        no warning signs: open now; a check may run alongside
  function whenToLookUp(result) {
    if (!result || result.verdict === 'block') return 'not_needed';
    if (result.recommendedAction === 'GO_BACK' || result.recommendedAction === 'DO_NOT_ENTER_INFO') return 'not_needed';
    if (result.verdict === 'warn') return 'before_opening';
    return 'optional';
  }

  // A decision -> the result in docs/interfaces.md.
  function toResult(decision) {
    const evidence = [];
    const seen = new Set();
    for (const reason of decision.reasons) {
      for (const f of reason.findings) {
        if (!f.evidence) continue;
        const key = `${reason.code}|${f.evidence.kind}|${f.evidence.value}`;
        if (seen.has(key)) continue;
        seen.add(key);
        evidence.push({ kind: f.evidence.kind, value: f.evidence.value, reasonCode: reason.code });
      }
    }
    return {
      schemaVersion: SCHEMA_VERSION,
      verdict: decision.verdict,
      reasons: decision.reasons.map(reason => explain(reason.findings[0])),
      recommendedAction: decision.recommendedAction,
      evidence,
    };
  }

  // Text from websites and emails is written by whoever made them, scammers
  // included. Before any check:
  //   - every field becomes text of a sensible length (a huge field must not
  //     slow the checks down; page text keeps MAX_TEXT so late pop-ups are read)
  //   - invisible characters are removed and look-alike letters made plain:
  //     "Pay\u200bPal" (a hidden space) and "ＰａｙＰａｌ" (wide letters) both
  //     become "PayPal", so they can't sneak a company name past the checks.
  const LIMITS = { text: MAX_TEXT, short: 1000, url: 4096, links: 500, forms: 50, headings: 3 };
  const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/g;
  function cleanText(value, max) {
    if (typeof value !== 'string') return '';
    const cut = value.length > max * 2 ? value.slice(0, max * 2) : value;
    return cut.normalize('NFKC').replace(INVISIBLE, '').slice(0, max);
  }
  function cleanInput(input) {
    const ctx = input.context && typeof input.context === 'object' ? input.context : {};
    const surrounding = ctx.surroundingResult && typeof ctx.surroundingResult === 'object' ? ctx.surroundingResult : null;
    return {
      source: input.source,
      pageUrl: cleanText(input.pageUrl, LIMITS.url),
      pageTitle: cleanText(input.pageTitle, LIMITS.short),
      visibleText: cleanText(input.visibleText, LIMITS.text),
      links: (Array.isArray(input.links) ? input.links.slice(0, LIMITS.links) : [])
        .filter(l => l && typeof l === 'object')
        .map(l => ({ text: cleanText(l.text, LIMITS.short), url: typeof l.url === 'string' ? l.url.slice(0, LIMITS.url) : '' })),
      forms: (Array.isArray(input.forms) ? input.forms.slice(0, LIMITS.forms) : [])
        .filter(f => f && typeof f === 'object')
        .map(f => ({ action: typeof f.action === 'string' ? f.action.slice(0, LIMITS.url) : '', hasPassword: f.hasPassword === true, hasPaymentField: f.hasPaymentField === true || f.hasPayment === true })),
      context: {
        senderName: cleanText(ctx.senderName, LIMITS.short),
        senderEmail: cleanText(ctx.senderEmail, LIMITS.short),
        subject: cleanText(ctx.subject, LIMITS.short),
        nearbyText: cleanText(ctx.nearbyText, LIMITS.short),
        inAd: ctx.inAd === true,
        mainHeadings: (Array.isArray(ctx.mainHeadings) ? ctx.mainHeadings.slice(0, LIMITS.headings) : []).map(h => cleanText(h, LIMITS.short)),
        surroundingResult: surrounding ? { verdict: String(surrounding.verdict || ''), recommendedAction: String(surrounding.recommendedAction || '') } : undefined,
        // source 'payment': what showed the person was about to pay, and the button's own words
        trigger: ['button', 'submit', 'payment_field', 'money_move'].includes(ctx.trigger) ? ctx.trigger : '',
        buttonText: cleanText(ctx.buttonText, 100),
        toldToSend: ctx.toldToSend === true, // the person's own answer to "is someone telling you to send this?"
      },
    };
  }

  // THE entry point. See docs/interfaces.md.
  //   options.lookup  a remote lookup's answer (see lookupFindings), if there is one
  function analyze(input, options = {}) {
    try {
      if (!input || typeof input !== 'object') return { ...UNKNOWN };
      const evaluation = evaluate(cleanInput(input), options || {});
      if (evaluation.incomplete && !evaluation.findings.length) return { ...UNKNOWN };
      return toResult(evaluation.decision);
    } catch (e) {
      return { ...UNKNOWN };
    }
  }

  core.analyzer = { SCHEMA_VERSION, MAX_TEXT, analyze, evaluate, cleanInput, toResult, whenToLookUp };
  if (typeof module !== 'undefined') module.exports = core.analyzer;
})();

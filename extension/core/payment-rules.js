// payment-rules.js: the transaction check. Someone is about to pay on a website
// (a "Place order" / "Pay now" button, or a card box): what do we know about this store?
//
// Like the other rule files, it only says what it FOUND. risk-policy.js decides what that
// means (decidePayment), and explanations.js words it.
//
// Findings:
//   KNOWN_THREAT                 the page, or where the card form sends, is on the known-dangerous list (url-rules.js)
//   LOOKALIKE_DOMAIN             the address imitates a known store or company ("wa1mart-deals.shop")
//   CREDENTIALS_SENT_ELSEWHERE   the card form sends to a different website (a known payment processor is normal)
//   INSECURE_FORM                the checkout page, or where it sends, has no secure connection (plain http)
//   SIGN_IN_ON_FREE_HOSTING      a payment page on a free website anyone can make
//   NUMBER_ADDRESS               a payment page on a raw number address
//   IMPERSONATED_SITE / FAKE_SIGN_IN_PAGE   a page that calls itself a known company but isn't on its website
//   RISKY_PAYMENT_METHOD         asks you to pay with gift cards, a wire transfer, crypto, Zelle...
//   TOO_GOOD_PRICE               "90% off everything", "liquidation sale"
//   PRESSURE_TACTICS             a checkout countdown: "only 2 minutes left"
//   RISKY_DOMAIN_ENDING          an ending scam shops often use (.xyz, .top, .shop...)
//   UNKNOWN_STORE                not one of the big stores we know (data/stores.js). Not a scam sign by itself.
//
// On a known store's (or a real bank's) OWN website only the list and an unsecured page count: real stores have
// countdown deals and "add a gift card" boxes too, and we must never stand in the way of a real purchase.
//
// Privacy: forms are { action, hasPaymentField } only. Nothing anyone typed ever reaches this file.

(function () {
  'use strict';
  const core = globalThis.GranblockCore = globalThis.GranblockCore || {};
  if (typeof require !== 'undefined') {
    if (!core.urlNormalizer) require('./url-normalizer.js');
    if (!core.domainRules) require('./domain-rules.js');
    if (!core.urlRules) require('./url-rules.js');
    if (!core.moneyRules) require('./money-rules.js');
    if (!(globalThis.GranblockData && globalThis.GranblockData.stores)) require('../data/stores.js');
  }
  const { parseUrl, sameSite, isSameOrSubdomain, isFreeHosting } = core.urlNormalizer;
  const domainRules = core.domainRules;
  const urlRules = core.urlRules;
  const { KNOWN_STORES, PAYMENT_PROCESSORS, DEMO_STORES, SHOP_RISKY_ENDINGS } = globalThis.GranblockData.stores;

  const STORES = [...KNOWN_STORES, ...DEMO_STORES];
  // Look-alikes are checked against every company and every store, once each.
  const LOOKALIKE_LIST = [...domainRules.BRANDS, ...STORES.filter(s => !domainRules.BRANDS.some(b => b.keys.some(k => s.keys.includes(k))))];

  // Your own computer (localhost) counts as secure, as it does in Chrome.
  const ownComputer = host => /^(localhost|.+\.localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(host);

  // The known store this website belongs to, or null.
  function knownStoreFor(hostname) {
    const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
    return STORES.find(s => s.domains.some(d => isSameOrSubdomain(host, d))) || null;
  }

  const isProcessor = hostname => PAYMENT_PROCESSORS.some(d => isSameOrSubdomain(hostname, d));

  // ---------- wording on the checkout page ----------
  // Only the ways a fake store asks to be paid. "Add a gift card" and "gift card or discount code"
  // are normal at a real checkout and never count.
  const HARD_TO_REFUND = '(zelle|wire transfers?|bank wire|western union|moneygram|bitcoin|btc|crypto\\w*|usdt|tether|cash ?app|venmo)';
  const RISKY_METHOD = [
    new RegExp(`\\b(pay|payment|send (the )?(money|payment))\\s+(only\\s+)?(with|by|via|using|through)\\s+(a\\s+|an\\s+)?${HARD_TO_REFUND}\\b`),
    new RegExp(`\\b(we|this store|this shop)\\s+(only\\s+)?accepts?\\b[^.!]{0,40}\\b(${HARD_TO_REFUND.slice(1, -1)}|gift ?cards?)\\b`),
    /\b(pay|payment)\s+(only\s+)?(with|by|using)\s+(\w+\s+)?gift ?cards?\s+only\b/,
    /\bgift ?cards?\s+only\b/,
    /\b(buy|purchase|get)\b[^.!]{0,40}\bgift ?cards?\b[^.!]{0,60}\b(send|enter|give|text|email)\b[^.!]{0,30}\b(codes?|numbers?|pins?)\b/,
    new RegExp(`\\b(only|accepted)\\b[^.!]{0,20}\\bpayment methods?\\b[^.!]{0,30}\\b${HARD_TO_REFUND}\\b`),
  ];
  // Prices far below what anything costs: 75%+ off, closing-down and liquidation sales.
  const TOO_GOOD = [
    /\b(7[5-9]|[89]\d)\s?% off\b/,
    /\bsave (7[5-9]|[89]\d)\s?%/,
    /\beverything must go\b/,
    /\bliquidation (sale|prices?)\b/,
    /\b(closing down|going out of business|warehouse clearance) sale\b/,
  ];
  // Countdown pressure at the moment of paying. "Only 3 left in stock" is normal and doesn't count.
  const COUNTDOWN = [
    /\bonly \d+ (minutes?|mins?|seconds?|secs?) (left|remaining)\b/,
    /\b(offer|deal|price|discount|sale|reservation|your cart|cart|order) (ends|expires|is reserved|reserved) (in|for) \d/,
    /\b(complete|place|finish) (your )?(order|purchase|payment|checkout) (within|in the next) \d+ (minutes?|mins?|seconds?)\b/,
    /\b\d{1,2}:\d{2} (left|remaining)\b/,
    /\b(hurry|act fast)\b[^.!]{0,30}\b(minutes?|seconds?|expires?|ends?)\b/,
  ];

  function firstMatch(patterns, lower) {
    for (const p of patterns) {
      const m = lower.match(p);
      if (m) return m[0];
    }
    return '';
  }

  function checkWording(text) {
    const lower = String(text || '').toLowerCase();
    const findings = [];
    const add = (code, value, data = {}) => findings.push({ code, subject: 'page', data: { variant: 'checkout', ...data }, evidence: { kind: 'text', value } });
    const method = firstMatch(RISKY_METHOD, lower);
    if (method) add('RISKY_PAYMENT_METHOD', method);
    const price = firstMatch(TOO_GOOD, lower);
    if (price) add('TOO_GOOD_PRICE', price);
    const rush = firstMatch(COUNTDOWN, lower);
    if (rush) add('PRESSURE_TACTICS', rush);
    return findings;
  }

  // ---------- the check ----------
  //   page   parseUrl() of the page
  //   input  the cleaned analyzer input (forms are { action, hasPassword, hasPaymentField })
  // Returns { findings, store } where store is the known store's name, or ''.
  function checkPayment(page, input) {
    const { hostname, host } = page;
    const findings = [];
    const store = knownStoreFor(hostname);
    const paymentForms = (input.forms || []).filter(f => f.hasPaymentField || f.hasPassword);

    // Not secure: the checkout page itself, or where the card form sends.
    const insecure = (page.protocol === 'http:' && !ownComputer(hostname)) ? page.href
      : (paymentForms.map(f => parseUrl(f.action || '', page.href)).find(a => a.ok && a.protocol === 'http:' && !ownComputer(a.hostname)) || {}).href;
    if (insecure) findings.push({ code: 'INSECURE_FORM', subject: 'page', data: { host, variant: 'checkout' }, evidence: { kind: 'url', value: insecure } });

    // On the known-dangerous list: the page, or where the card form sends.
    const pageThreat = urlRules.knownThreat(page);
    if (pageThreat) {
      findings.push({ code: 'KNOWN_THREAT', subject: 'page', data: { host, trusted: pageThreat.source.trusted, source: pageThreat.source.name }, evidence: { kind: 'url', value: page.href } });
    }

    if (store) return { findings, store: store.label };
    // A real bank's or money service's own website: nothing here is a fake store ("Pay with Zelle" is
    // its own product). Whether someone is being talked into sending is core/money-rules.js.
    const service = core.moneyRules.serviceFor(hostname);
    if (service) return { findings, store: service.label };

    findings.push({ code: 'UNKNOWN_STORE', subject: 'page', data: { host: host.replace(/^www\./, '') }, evidence: { kind: 'domain', value: hostname } });
    const address = urlRules.checkAddress(page, 'page').filter(f => f.code !== 'KNOWN_THREAT');
    findings.push(...address);
    const ending = hostname.split('.').pop();
    if (SHOP_RISKY_ENDINGS.includes(ending) && !address.some(f => f.code === 'RISKY_DOMAIN_ENDING')) {
      findings.push({ code: 'RISKY_DOMAIN_ENDING', subject: 'page', data: { host, ending }, evidence: { kind: 'domain', value: hostname } });
    }
    findings.push(...domainRules.checkAddress(hostname, 'page', LOOKALIKE_LIST));

    // A store page dressed as a company it isn't.
    const claim = `${input.pageTitle || ''}\n${((input.context || {}).mainHeadings || []).join('\n')}`;
    const pretend = domainRules.checkSignInPage(claim, hostname, paymentForms.length > 0);
    findings.push(...(pretend.length ? pretend : domainRules.checkImpersonatedPage(input.pageTitle, hostname)));

    // Where the card details would go.
    let elsewhere = false;
    let formThreat = !!pageThreat;
    for (const form of paymentForms) {
      const action = parseUrl(form.action || '', page.href);
      if (!action.ok || !action.isWeb) continue;
      const threat = urlRules.knownThreat(action);
      if (threat && !formThreat) {
        formThreat = true;
        findings.push({ code: 'KNOWN_THREAT', subject: 'form', data: { host: action.host, trusted: threat.source.trusted, source: threat.source.name }, evidence: { kind: 'form', value: action.href } });
      }
      if (!elsewhere && !sameSite(action.hostname, hostname) && !isProcessor(action.hostname)) {
        elsewhere = true;
        findings.push({ code: 'CREDENTIALS_SENT_ELSEWHERE', subject: 'page', data: { host, elsewhere: action.host, variant: 'checkout' }, evidence: { kind: 'form', value: action.href } });
      }
    }
    if (isFreeHosting(hostname)) findings.push({ code: 'SIGN_IN_ON_FREE_HOSTING', subject: 'page', data: { host, variant: 'checkout' }, evidence: { kind: 'url', value: page.href } });

    findings.push(...checkWording(`${input.pageTitle || ''}\n${input.visibleText || ''}`));
    return { findings, store: '' };
  }

  core.paymentRules = { STORES, LOOKALIKE_LIST, knownStoreFor, isProcessor, checkWording, checkPayment };
  if (typeof module !== 'undefined') module.exports = core.paymentRules;
})();

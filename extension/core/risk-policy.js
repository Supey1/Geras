// risk-policy.js: which warning signs, and which combinations, lead to each verdict.
//
// This is the only file that decides what the evidence MEANS. The rule files
// only say what they found.
//
// Every warning sign has a tier:
//   confirmed  on the known-dangerous list from a TRUSTED source
//   strong     no innocent explanation: enough on its own to stop someone
//   moderate   a real warning sign, but there can be innocent reasons
//   weak       common on normal websites too: never enough on its own,
//              however many weak signs there are
// and points (each kind of sign counts once, however often it appears).
//
// The verdict:
//   block                          any confirmed sign
//   warn + GO_BACK / DO_NOT_ENTER  any strong sign,
//                                  OR 5+ points with at least one moderate sign
//   warn + VERIFY_INDEPENDENTLY    1+ points (shown, never interrupts)
//   no_warning_signs               nothing
// A known-dangerous match from an UNTRUSTED source is strong, not confirmed:
// it stops the person, but they can choose to continue.
//
// Before points are added up, some wording is set aside (keepText): on
// websites and around links, one scary phrase needs backing up.
//
// | Example                                         | Verdict                       |
// |-------------------------------------------------|-------------------------------|
// | Address on the trusted known-dangerous list     | block                         |
// | paypal.com.fake-domain.example                  | warn, stop (strong)           |
// | paypa1-secure.example alone                     | warn, verify (moderate, 4)    |
// | paypa1-secure.xyz                               | warn, stop (4 + 1, moderate)  |
// | Shortened link + .xyz + "act now" + brand name  | warn, verify (weak only)      |
// | .xyz ending alone, or "urgent" alone in an email| warn, verify                  |
// | "urgent" alone on a webpage                     | no warning signs (keepText)   |

(function () {
  'use strict';
  const core = globalThis.GranblockCore = globalThis.GranblockCore || {};

  const STOP_AT = 5;
  const SHOW_AT = 1;

  // group: what kind of evidence it is (used by keepText).
  //   threat, destination, identity, page, claim, request, pressure, combo, context
  const RULES = {
    KNOWN_THREAT: { tier: 'confirmed', points: 10, group: 'threat' },

    FAKE_SIGN_IN_PAGE: { tier: 'strong', points: 5, group: 'identity' },
    INSIDE_SCAM_EMAIL: { tier: 'strong', points: 5, group: 'context' },
    // Scam stories with no innocent version (text-rules.js checks for "not"/"never" first).
    // story: the finding already needs two parts of the scam ("send crypto" AND
    // "get more back"; a job AND a fee), so keepText counts it as two.
    CRYPTO_GIVEAWAY: { tier: 'strong', points: 5, group: 'request', story: true },
    JOB_FEE: { tier: 'strong', points: 5, group: 'request', story: true },
    OVERPAYMENT: { tier: 'strong', points: 5, group: 'request', story: true },
    RECOVERY_FEE: { tier: 'strong', points: 5, group: 'request', story: true },
    SEXTORTION_THREAT: { tier: 'strong', points: 5, group: 'pressure', story: true },
    // Getting people to move their own money (text-rules.js checkMoneyOrders).
    MOVE_MONEY_TO_SAFETY: { tier: 'strong', points: 5, group: 'request', story: true },
    COURIER_PICKUP: { tier: 'strong', points: 5, group: 'request', story: true },
    COACHED_TO_LIE: { tier: 'strong', points: 5, group: 'pressure', story: true },
    CRYPTO_ATM: { tier: 'strong', points: 5, group: 'request', story: true },
    // Real suppliers do change banks. So do scammers in the middle of a real sale: check by phone.
    CHANGED_BANK_DETAILS: { tier: 'moderate', points: 4, group: 'request', story: true },

    LOOKALIKE_DOMAIN: { tier: 'moderate', points: 4, group: 'destination' },
    IMPERSONATED_SITE: { tier: 'moderate', points: 4, group: 'identity' },
    HIDDEN_DESTINATION: { tier: 'moderate', points: 3, group: 'destination' },
    MISLEADING_URL: { tier: 'moderate', points: 3, group: 'destination' },
    NUMBER_ADDRESS: { tier: 'moderate', points: 3, group: 'destination' },
    SENDER_NAME_MISMATCH: { tier: 'moderate', points: 4, group: 'identity' },
    LOOKALIKE_SENDER: { tier: 'moderate', points: 4, group: 'identity' },
    SIGN_IN_ON_FREE_HOSTING: { tier: 'moderate', points: 3, group: 'page' },
    CREDENTIALS_SENT_ELSEWHERE: { tier: 'moderate', points: 3, group: 'page' },
    PRIZE_CLAIM: { tier: 'moderate', points: 3, group: 'claim' },
    ACCOUNT_PROBLEM_CLAIM: { tier: 'moderate', points: 3, email: 2, group: 'claim' },
    DELIVERY_PROBLEM_CLAIM: { tier: 'moderate', points: 2, group: 'claim' },
    TECH_SUPPORT_CLAIM: { tier: 'moderate', points: 2, group: 'claim' },
    FAMILY_EMERGENCY: { tier: 'moderate', points: 3, group: 'claim' },
    PAYMENT_METHOD_REQUEST: { tier: 'moderate', points: 3, group: 'request' },
    PAY_TO_CLAIM: { tier: 'moderate', points: 3, group: 'request' },
    PERSONAL_INFO_REQUEST: { tier: 'moderate', points: 2, group: 'request' },
    CALL_THIS_NUMBER: { tier: 'moderate', points: 3, group: 'request' },
    SECRECY_REQUEST: { tier: 'moderate', points: 3, group: 'pressure' },
    PRIZE_WITH_PRESSURE: { tier: 'moderate', points: 2, group: 'combo' },
    THREAT_OF_CONSEQUENCES: { tier: 'moderate', points: 3, group: 'pressure' },
    URGENT_PAYMENT_REQUEST: { tier: 'moderate', points: 2, group: 'combo' },
    AGENCY_DOES_NOT_EMAIL: { tier: 'moderate', points: 4, group: 'identity' },
    INVESTMENT_PROMISE: { tier: 'moderate', points: 3, group: 'claim' },
    CELEBRITY_ENDORSEMENT: { tier: 'moderate', points: 3, group: 'claim' },
    INVESTMENT_PITCH: { tier: 'moderate', points: 2, group: 'combo' },
    JOB_DETAILS_REQUEST: { tier: 'moderate', points: 4, group: 'request', story: true },
    CHARGE_WITH_PRESSURE: { tier: 'moderate', points: 2, group: 'combo' },

    BRAND_NAME_MISMATCH: { tier: 'weak', points: 2, group: 'destination' },
    COMPANY_ON_FREE_EMAIL: { tier: 'weak', points: 2, group: 'identity' },
    INSECURE_FORM: { tier: 'weak', points: 2, group: 'page' },
    SHORTENED_LINK: { tier: 'weak', points: 1, group: 'destination' },
    RISKY_DOMAIN_ENDING: { tier: 'weak', points: 1, group: 'destination' },
    PRESSURE_TACTICS: { tier: 'weak', points: 1, group: 'pressure' },
    PAYMENT_DEMAND: { tier: 'weak', points: 1, group: 'request' },
    UNVERIFIED_PRIZE_CLAIM: { tier: 'weak', points: 0, group: 'destination' },
    // Normal at a real brokerage: explains an investment pitch, never warns alone.
    DEPOSIT_TO_TRADE: { tier: 'weak', points: 0, group: 'request' },
    UNEXPECTED_CHARGE: { tier: 'moderate', points: 3, group: 'claim' },

    // The transaction check (source 'payment', core/payment-rules.js). See decide() below.
    RISKY_PAYMENT_METHOD: { tier: 'strong', points: 5, group: 'request' },
    TOO_GOOD_PRICE: { tier: 'weak', points: 1, group: 'claim' },
    UNKNOWN_STORE: { tier: 'weak', points: 1, group: 'context' },
    // Before sending money (core/money-rules.js): the question, and the person's own "yes".
    MONEY_LEAVES_NOW: { tier: 'weak', points: 1, group: 'context' },
    TOLD_TO_SEND_MONEY: { tier: 'strong', points: 5, group: 'request' },
  };

  // When someone is about to PAY, these have no innocent version and stop the click on their own:
  // a fake store's address, a hard-to-refund payment method, card details sent to another website,
  // no secure connection, a free website or a number address, a page pretending to be a company.
  const PAYMENT_STRONG = new Set([
    'LOOKALIKE_DOMAIN', 'RISKY_PAYMENT_METHOD', 'CREDENTIALS_SENT_ELSEWHERE', 'INSECURE_FORM',
    'SIGN_IN_ON_FREE_HOSTING', 'NUMBER_ADDRESS', 'FAKE_SIGN_IN_PAGE', 'IMPERSONATED_SITE', 'MISLEADING_URL',
  ]);
  // "We don't know this store": the reason for the MEDIUM level, never a scam sign.
  const PAYMENT_NOTE = 'UNKNOWN_STORE';
  // Everything else when paying (an odd website ending, a too-good price, a countdown) is a SOFT
  // sign: honest small shops have one now and then. One alone is shown; two together stop the click.
  const PAYMENT_SOFT_TO_STOP = 2;
  function paymentTier(finding) {
    const base = tierFor(finding);
    if (base === 'confirmed' || base === 'strong' || PAYMENT_STRONG.has(finding.code)) return base === 'confirmed' ? 'confirmed' : 'strong';
    return finding.code === PAYMENT_NOTE ? 'weak' : 'moderate';
  }
  const PAYMENT_POINTS = { confirmed: 10, strong: 5, moderate: 2, weak: 1 };

  const TEXT_GROUPS = new Set(['claim', 'request', 'pressure']);

  // Signs that are much stronger together than apart. A combination is added
  // when at least one sign from EACH group is present.
  const COMBOS = [
    { groups: [['PRIZE_CLAIM'], ['PRESSURE_TACTICS']], adds: 'PRIZE_WITH_PRESSURE' },
    // "Urgent financial action": asking for money, plus a deadline or a threat.
    // A normal bill ("payment due May 3") has the first part only.
    { groups: [['PAYMENT_DEMAND', 'PAYMENT_METHOD_REQUEST', 'PAY_TO_CLAIM'], ['PRESSURE_TACTICS', 'THREAT_OF_CONSEQUENCES']], adds: 'URGENT_PAYMENT_REQUEST' },
    // "Refund" scam: a surprise charge AND a deadline to call. A real receipt
    // with a number to cancel has no deadline.
    { groups: [['UNEXPECTED_CHARGE'], ['PRESSURE_TACTICS', 'THREAT_OF_CONSEQUENCES']], adds: 'CHARGE_WITH_PRESSURE' },
    // Investment scam: promised profits (or a famous name) AND putting money in.
    // A brokerage's "fund your account to start trading" has the second part only.
    { groups: [['INVESTMENT_PROMISE', 'CELEBRITY_ENDORSEMENT'], ['DEPOSIT_TO_TRADE', 'PAYMENT_METHOD_REQUEST', 'PAY_TO_CLAIM']], adds: 'INVESTMENT_PITCH' },
  ];

  // Some findings are stronger (or weaker) than their code's usual tier,
  // depending on the trick used or the kind of message.
  function tierFor(finding) {
    const rule = RULES[finding.code];
    if (!rule) return 'weak';
    const d = finding.data || {};
    // Company name, someone else's address: matters in an account alert, much less in a newsletter.
    if (finding.code === 'SENDER_NAME_MISMATCH') {
      if (d.variant === 'address_in_name') return 'strong'; // "service@paypal.com" written into the NAME
      if (d.variant === 'not_alert') return 'weak';
      return 'moderate'; // 'alert', 'free_mail'
    }
    // An email that says it's a company's alert, but none of its links go to that company.
    if (finding.code === 'BRAND_NAME_MISMATCH' && d.variant === 'message' && d.alert) return 'moderate';
    // A link through an email service or ad network: we can't see where it ends up.
    if (finding.code === 'HIDDEN_DESTINATION' && d.variant === 'via_service') return 'weak';
    // A link that SHOWS a company's real website (www.irs.gov) but goes elsewhere: no innocent use.
    if (finding.code === 'HIDDEN_DESTINATION' && d.shownBrand) return 'strong';
    // Letters from another alphabet to spell a company's name: no innocent use either.
    if (finding.code === 'LOOKALIKE_DOMAIN' && d.technique === 'other_alphabet') return 'strong';
    if (finding.code === 'KNOWN_THREAT' && !d.trusted) return 'strong';
    // Writing a company's real website in front of a fake one has no innocent use.
    if (finding.code === 'LOOKALIKE_DOMAIN' && d.technique === 'official_domain_in_front') return 'strong';
    // Neither does "paypal.com@evil.example".
    if (finding.code === 'MISLEADING_URL' && d.trick === 'before_at') return 'strong';
    // A sign-in name hidden in a link is odd, but not proof of anything.
    if (finding.code === 'MISLEADING_URL' && d.trick === 'hidden_login') return 'weak';
    // A prize AD whose claim button goes to a website we can't tie to the company: the
    // second half of the prize scam ("claim it over there"), not just a missing check.
    if (finding.code === 'UNVERIFIED_PRIZE_CLAIM' && d.inAd) return 'moderate';
    return rule.tier;
  }

  function pointsFor(finding, source) {
    const rule = RULES[finding.code];
    if (!rule) return 0;
    // Through a click-counting service we can't see where a link ends up. Worth
    // saying alongside other warning signs, but no reason to warn on its own:
    // every normal newsletter does this.
    if (finding.code === 'HIDDEN_DESTINATION' && (finding.data || {}).variant === 'via_service') return 0;
    const tier = tierFor(finding);
    if (tier === 'strong' && rule.tier !== 'strong') return STOP_AT;
    if (tier === 'moderate' && rule.tier === 'weak') return 3;
    if (tier === 'weak' && rule.tier !== 'weak') return 1;
    return rule[source] !== undefined ? rule[source] : rule.points;
  }

  function isText(finding) {
    return TEXT_GROUPS.has((RULES[finding.code] || {}).group);
  }

  // Which wording findings count?
  // On websites and around links, one scary phrase alone is too common
  // (a bank's safety tips say "your account is locked" too). Wording counts
  // only if another kind of evidence backs it up, or if it tells two parts
  // of a scam story (like "you won" + "pay a fee", or one "story" finding
  // that needed two parts to be found at all). On a page that talks
  // ABOUT scams, wording counts only with other evidence.
  // Emails are written TO the person, so their wording usually counts, except:
  //   officialSource  sent from a company's own address, and every link goes
  //                   to that company: like the company's own website, a real
  //                   bank alert says "unusual activity" too. Nothing to count.
  //   isScamAdvice    a newsletter warning ABOUT scams: needs other evidence
  //   marketing       a newsletter or ad: "act now" alone is ordinary, so the
  //                   same rule as websites
  function keepText(textFindings, otherFindings, source, isScamAdvice, { marketing = false, officialSource = false } = {}) {
    if (source === 'email') {
      if (officialSource) return [];
      if (!isScamAdvice && !marketing) return textFindings;
    }
    const backedUp = otherFindings.some(f => pointsFor(f, source) > 0);
    if (backedUp) return textFindings;
    if (isScamAdvice) return [];
    const groups = new Set(textFindings.map(f => RULES[f.code].group));
    const story = textFindings.some(f => RULES[f.code].story);
    return groups.size >= 2 || story ? textFindings : [];
  }

  // Turns findings into a decision.
  //   source          'webpage' | 'email' | 'link'
  //   asksForSecrets  the page has a password or payment box
  // Returns { verdict, recommendedAction, confirmed, stops, score, reasons: [{ code, points, tier, findings }] }
  //   'payment'       the transaction check: strong signs (PAYMENT_STRONG) stop the click, and so do
  //                   two soft signs together; asksForSecrets means it was a card box, not a button.
  function decide(findings, source, { asksForSecrets = false } = {}) {
    const paying = source === 'payment';
    const tierOf = paying ? paymentTier : tierFor;
    const pointsOf = paying ? f => PAYMENT_POINTS[paymentTier(f)] : f => pointsFor(f, source);
    const all = findings.slice();
    const codes = new Set(all.map(f => f.code));
    for (const combo of paying ? [] : COMBOS) {
      if (combo.groups.every(group => group.some(code => codes.has(code))) && !codes.has(combo.adds)) {
        all.push({ code: combo.adds, subject: 'text', data: {}, evidence: null });
      }
    }

    // One reason per code. Its points and tier are the strongest of its findings.
    const RANK = { weak: 0, moderate: 1, strong: 2, confirmed: 3 };
    const byCode = new Map();
    for (const f of all) {
      const points = pointsOf(f);
      const tier = tierOf(f);
      const entry = byCode.get(f.code);
      if (!entry) byCode.set(f.code, { code: f.code, points, tier, findings: [f] });
      else {
        entry.findings.push(f);
        if (RANK[tier] > RANK[entry.tier] || (tier === entry.tier && points > entry.points)) {
          entry.points = points;
          entry.tier = tier;
          entry.findings.unshift(entry.findings.pop()); // the strongest finding explains the reason
        }
      }
    }
    const reasons = [...byCode.values()].sort((a, b) => RANK[b.tier] - RANK[a.tier] || b.points - a.points);
    const score = reasons.reduce((sum, r) => sum + r.points, 0);
    const tiers = new Set(reasons.map(r => r.tier));

    const confirmed = tiers.has('confirmed');
    const stops = confirmed || tiers.has('strong') || (paying
      ? reasons.filter(r => r.tier === 'moderate').length >= PAYMENT_SOFT_TO_STOP
      : score >= STOP_AT && tiers.has('moderate'));

    let verdict, recommendedAction;
    if (confirmed) {
      verdict = 'block';
      recommendedAction = 'GO_BACK';
    } else if (stops) {
      verdict = 'warn';
      recommendedAction = (source === 'webpage' || paying) && asksForSecrets ? 'DO_NOT_ENTER_INFO' : 'GO_BACK';
    } else if (score >= SHOW_AT) {
      verdict = 'warn';
      recommendedAction = 'VERIFY_INDEPENDENTLY';
    } else {
      verdict = 'no_warning_signs';
      recommendedAction = 'NONE';
    }
    // Paying, with real scam signs: "we don't know this store, that doesn't mean it's fake" would only muddy them.
    const shown = paying && stops ? reasons.filter(r => r.code !== PAYMENT_NOTE) : reasons;
    return {
      verdict,
      recommendedAction,
      confirmed,
      stops,
      score,
      reasons: verdict === 'no_warning_signs' ? [] : shown,
    };
  }

  core.riskPolicy = { RULES, COMBOS, STOP_AT, SHOW_AT, PAYMENT_STRONG, PAYMENT_SOFT_TO_STOP, tierFor, paymentTier, pointsFor, isText, keepText, decide };
  if (typeof module !== 'undefined') module.exports = core.riskPolicy;
})();

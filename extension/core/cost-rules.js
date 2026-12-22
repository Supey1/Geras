// cost-rules.js: what will this really cost? For subscriptions that start free or cheap, and for
// borrowing money. It reads the numbers a page already shows and does the arithmetic.
//
// This is NOT a scam check. Subscriptions and loans are legal, and most are honest, so there is no
// verdict, no points, and no threat level here: only facts, and only when the page states them.
// If the page isn't clear, the answer is null. A wrong number would be worse than none.
//
//   findSubscription(text) -> null or
//     { trial, trialDays, introPrice, price, period, perYear, dueToday }
//       trial       it starts free, or at a lower price, and then charges
//       trialDays   how long that lasts, or null if the page doesn't say
//       introPrice  what it costs until then (0 for free), or null
//       price       the regular price, or null if the page shows several and we can't tell which
//       period      'week' | '4 weeks' | 'month' | '3 months' | '6 months' | 'year' (null with no price)
//       perYear     the regular price for a whole year
//       dueToday    the total the page says is charged now, or null
//   findLoan(text) -> null or
//     { kind: 'loan' | 'pay_later', borrow, repay, extra, days, payments, payment, every, apr, aprStated }
//       borrow, repay, extra   dollars, or null when the page doesn't say
//       apr         the yearly rate in percent, or null; aprStated: true if the page says it itself
//
// It only sees the page's visible words. An amount someone typed is never read.

(function () {
  'use strict';
  const core = globalThis.GranblockCore = globalThis.GranblockCore || {};

  const MONEY = '\\$\\s?(\\d{1,3}(?:,\\d{3})+(?:\\.\\d{1,2})?|\\d{1,6}(?:\\.\\d{1,2})?)';
  const SPAN = '(?:[^.!?]|\\.\\d)'; // within one sentence ("$39.99" doesn't end it)
  const toNumber = s => Number(String(s).replace(/,/g, ''));
  const WORDS = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, ten: 10, twelve: 12, fourteen: 14, thirty: 30, first: 1 };
  const NUM = '(\\d{1,3}|one|two|three|four|five|six|seven|eight|ten|twelve|fourteen|thirty)';
  const count = s => (WORDS[s] !== undefined ? WORDS[s] : Number(s));
  const UNIT_DAYS = { day: 1, week: 7, month: 30, year: 365 };
  const daysIn = (n, unit) => count(n) * UNIT_DAYS[unit.replace(/s$/, '')];
  const clean = text => String(text || '').slice(0, 50000).toLowerCase().replace(/[\u2010-\u2015]/g, '-').replace(/\s+/g, ' ');

  // ---------- subscriptions ----------

  // "$39.99/month", "$39.99 per month", "$119 billed annually", "$9 every 4 weeks"
  const PERIODS = [
    ['4 weeks', '(?:every|per) (?:4|four) weeks'],
    ['3 months', '(?:every|per) (?:3|three) months|quarterly|(?:a|per|each|every) quarter'],
    ['6 months', '(?:every|per) (?:6|six) months'],
    ['week', '(?:/|per|a|each|every) ?(?:week|wk)\\b|weekly'],
    ['month', '(?:/|per|a|each|every) ?(?:month|mo)\\b|monthly'],
    ['year', '(?:/|per|a|each|every) ?(?:year|yr)\\b|yearly|annually'],
  ];
  const PER_YEAR = { week: 52, '4 weeks': 13, month: 12, '3 months': 4, '6 months': 2, year: 1 };
  const ANY_PERIOD = PERIODS.map(p => p[1]).join('|');
  const PRICE = new RegExp(`${MONEY}(?: ?(?:usd|\\+ ?tax|plus tax))?,? ?(?:(?:is )?(?:billed|charged|paid|due) )?(${ANY_PERIOD})`, 'g');
  const periodOf = words => PERIODS.find(p => new RegExp(`^(?:${p[1]})`).test(words))[0];

  // Without words like these, "$1,200 a month" is rent and "$18 a week" is a job.
  const SUBSCRIBES = /\b(subscri(be|ption|ptions|ber)|membership|free trial|trial period|(\d+|seven|thirty)[- ]day trial|auto-?(matically )?(renew|ship|pay)\w*|renews?|recurring (charge|payment|billing)|cancel (any ?time|before|online)|until (you )?cancel)/;
  const NOT_ONE = /\b(no subscription|not a subscription|without a subscription|one[- ]time (payment|purchase|charge|fee)|(does not|doesn't|won't|will not|never) (auto-?)?renew|no (auto(matic)?[- ]?renewals?|recurring (charges|payments|billing)))\b/;
  // The regular price is the one that comes LATER.
  const LATER = /\b(then|after(wards)?|thereafter|after that|once (your|the) (free )?trial ends|when (your|the) (free )?trial ends|renews?|renewal|renewed|auto-?renews?|regular(ly)?|continues?)\b/;

  const FREE_FOR = [
    new RegExp(`\\b${NUM}[- ](day|week|month)s? (?:free )?trial\\b`),
    new RegExp(`\\bfree (?:trial )?for (?:the |your )?(?:first )?${NUM} (day|week|month)s?\\b`),
    new RegExp(`\\b(?:first|next) ${NUM} (day|week|month)s? (?:are |is )?(?:free|on us)\\b`),
    /\b(first) (day|week|month) (?:is )?(?:free|on us)\b/,
    new RegExp(`\\b${NUM} (day|week|month)s? free\\b`),
  ];
  const FREE_NOW = /\bfree trial\b|\btry (it |[a-z]+ )?(for )?free\b|\$0(\.00)? (due )?today\b|\b(due|total|pay) today:? \$0(\.00)?\b/;
  // "$1 for 14 days", "$4.99 for the first month"
  const CHEAP_FOR = new RegExp(`${MONEY} (?:for|during) (?:the |your )?(?:first )?(?:${NUM} )?(day|week|month)s?\\b`);

  // What the page charges now. A total well above the subscription's price means the person is buying
  // something else, and the trial is only an advertisement on the page ("Try Plus free for 30 days").
  const DUE_TODAY = [
    new RegExp(`\\b(?:total due today|total today|due today|pay today|due now)(?: is)?:? ?${MONEY}`),
    new RegExp(`${MONEY} (?:is )?due (?:today|now)\\b`),
    new RegExp(`\\b(?:order total|grand total|total due|amount due|total)(?: \\(usd\\))?:? ?${MONEY}`),
  ];

  function findSubscription(text) {
    const lower = clean(text);
    if (!SUBSCRIBES.test(lower)) return null;
    const prices = [];
    for (const m of lower.matchAll(PRICE)) {
      if (prices.length >= 40) break;
      const before = lower.slice(Math.max(0, m.index - 70), m.index);
      const after = lower.slice(m.index + m[0].length, m.index + m[0].length + 30);
      // "for the first 3 months": the starting price, not the regular one
      const intro = after.match(new RegExp(`^ ?for (?:the |your )?(?:first )?(?:${NUM} )?(day|week|month|year)s?\\b`));
      prices.push({ price: toNumber(m[1]), period: periodOf(m[2]), later: !intro && LATER.test(before.split(/[.!?] /).pop()), intro: !!intro, introDays: intro ? daysIn(intro[1] || '1', intro[2]) : null });
    }

    let trialDays = null;
    let introPrice = null;
    for (const p of FREE_FOR) {
      const m = lower.match(p);
      if (m) { trialDays = daysIn(m[1], m[2]); introPrice = 0; break; }
    }
    if (introPrice === null && FREE_NOW.test(lower)) introPrice = 0;
    // "$4.99/month for the first 3 months, then $19.99/month"
    const cheap = prices.find(p => p.intro);
    if (introPrice === null && cheap && prices.some(p => p.later)) { introPrice = cheap.price; trialDays = cheap.introDays; }
    if (introPrice === null) {
      const m = lower.match(CHEAP_FOR);
      if (m && LATER.test(lower.slice(m.index, m.index + 200))) { introPrice = toNumber(m[1]); trialDays = daysIn(m[2] || '1', m[3]); }
    }
    if (trialDays !== null && !(trialDays >= 1 && trialDays <= 370)) trialDays = null;

    // One clear regular price, or none: the one that comes "then" or "after"; otherwise the only one.
    const same = list => (new Set(list.map(p => `${p.price}|${p.period}`)).size === 1 ? list[0] : null);
    const later = prices.filter(p => p.later && p.price > 0);
    const regular = prices.filter(p => !p.intro && p.price > 0);
    const chosen = same(later) || (later.length ? null : same(regular));

    let dueToday = null;
    for (const p of DUE_TODAY) { const m = lower.match(p); if (m) { dueToday = toNumber(m[1]); break; } }
    if (dueToday !== null && dueToday > 1.15 * (chosen ? Math.max(chosen.price, introPrice || 0) : introPrice || 0)) return null; // 1.15: sales tax

    const trial = introPrice !== null && (!chosen || introPrice < chosen.price);
    if (NOT_ONE.test(lower) && !later.length) return null; // "no subscription", "does not renew"
    if (!chosen && !(trial && /\b(auto-?(matically )?renew|renews?|until (you )?cancel|cancel before|will be charged|be billed)/.test(lower))) return null;
    return {
      trial,
      trialDays: trial ? trialDays : null,
      introPrice: trial ? introPrice : null,
      price: chosen ? chosen.price : null,
      period: chosen ? chosen.period : null,
      perYear: chosen ? Math.round(chosen.price * PER_YEAR[chosen.period] * 100) / 100 : null,
      dueToday,
    };
  }

  // ---------- borrowing ----------

  const LOAN = /\b(pay ?day (loan|advance)|cash advance|title loan|installment loan|personal loan|short[- ]term loan|loan (amount|term|agreement|fee|cost|payment)|borrow(ed|ing)?|finance charge|lease[- ]to[- ]own|rent[- ]to[- ]own|payday|get (your |my )?(cash|loan))\b/;
  // A page ABOUT loans (a news story, a government guide) uses these words too, without an offer.
  const ADVICE = /\b(consumer financial protection|avoid(ing)? (payday|title) loans?|what is a (payday|title) loan|alternatives to (payday|title)|debt trap)\b/;
  const STATED_APR = [/\bapr\b[^.!?$]{0,25}?(\d{1,4}(?:\.\d{1,2})?) ?%/, /(\d{1,4}(?:\.\d{1,2})?) ?% ?(?:fixed |variable )?(?:apr|annual percentage rate)\b/];
  const APR_RANGE = /\d ?%? ?(-|to) ?\d{1,4}(\.\d{1,2})? ?% ?apr|\bapr\b[^.!?]{0,25}\d ?% ?(-|to) ?\d/;
  const BORROW = new RegExp(`\\b(?:borrow|loan amount|amount financed|amount borrowed|loan of|advance of|you (?:get|receive)|cash price)(?: is| of)?:? ?${MONEY}`);
  const REPAY = new RegExp(`\\b(?:repay|pay back|total (?:of payments|repayment|to repay|payback|cost)|payback amount|you(?:'ll| will) (?:owe|repay|pay))(?: is| of| only)?:? ?(?:a total of )?${MONEY}`);
  const FEE = new RegExp(`\\b(?:finance charge|loan fee|total fees?|(?<!(?:late|returned|application|annual|check|processing) )fee)(?: is| of)?:? ?${MONEY}(?! (?:per|for (?:each|every)))`);
  const FEE_PER_100 = new RegExp(`${MONEY}(?: fee)? (?:per|for (?:each|every)) \\$\\s?100\\b`);
  const TERM = [
    new RegExp(`\\b(?:in|within|due in|for|after|term(?: is| of)?:?|loan term:?) ${NUM}[- ](day|week|month)s?\\b`),
    new RegExp(`\\b${NUM}[- ](day|week|month)s? (?:loan|term|advance)\\b`),
  ];
  const NEXT_PAYDAY = /\b(by|on|until|due) (your |my )?next pay ?day\b/;
  // "4 interest-free payments of $25", "36 monthly payments of $60", "$19.99 a week for 78 weeks"
  const PAYMENTS = new RegExp(`\\b${NUM} (?:(?:equal|easy|interest[- ]free|(weekly|bi-?weekly|monthly)) )*(?:payments|installments|instalments) of ${MONEY}`);
  const PAY_FOR = new RegExp(`${MONEY} ?(?:/|per|a|each|every) ?(week|wk|month|mo) (?:for|x|over) ${NUM} (week|month|year)s?\\b`);
  const PAY_LATER = /\b(pay in (4|four)|klarna|afterpay|affirm|sezzle|zip pay|buy now,? pay later|pay later|interest[- ]free (payments|installments))\b/;

  // The yearly rate for `n` equal payments of `pay`, one every `stepDays`, on `borrow`. Halving search.
  function solveApr(borrow, pay, n, stepDays) {
    if (!(pay * n > borrow)) return 0;
    let low = 0;
    let high = 10; // 1000% per step
    for (let i = 0; i < 80; i++) {
      const r = (low + high) / 2;
      const worth = pay * (1 - Math.pow(1 + r, -n)) / r;
      if (worth > borrow) low = r; else high = r;
    }
    return low * (365 / stepDays) * 100;
  }

  const dollars = n => Math.round(n * 100) / 100;
  const valueOf = (pattern, lower) => { const m = lower.match(pattern); return m ? toNumber(m[1]) : null; };

  function findLoan(text) {
    const lower = clean(text);
    const later = PAY_LATER.test(lower);
    if (!LOAN.test(lower) && !later) return null;
    if (ADVICE.test(lower)) return null;

    let borrow = valueOf(BORROW, lower);
    let repay = valueOf(REPAY, lower);
    const fee = valueOf(FEE, lower);
    const per100 = valueOf(FEE_PER_100, lower);
    let days = null;
    for (const p of TERM) { const m = lower.match(p); if (m) { days = daysIn(m[1], m[2]); break; } }
    if (days === null && NEXT_PAYDAY.test(lower)) days = 14;

    let payments = null;
    let payment = null;
    let every = null;
    let m = lower.match(PAYMENTS);
    if (m) {
      payments = count(m[1]);
      payment = toNumber(m[3]);
      every = m[2] ? (m[2] === 'weekly' ? 'week' : m[2] === 'monthly' ? 'month' : '2 weeks') : (/every (2|two) weeks|bi-?weekly/.test(lower) ? '2 weeks' : null);
    } else if ((m = lower.match(PAY_FOR))) {
      const weekly = /^w/.test(m[2]);
      payment = toNumber(m[1]);
      payments = Math.round(daysIn(m[3], m[4]) / (weekly ? 7 : 30));
      if (m[4] === 'year') payments = count(m[3]) * (weekly ? 52 : 12);
      if ((weekly && m[4] === 'week') || (!weekly && m[4] === 'month')) payments = count(m[3]);
      every = weekly ? 'week' : 'month';
    }
    if (payments !== null && !(payments >= 2 && payments <= 480)) { payments = null; payment = null; every = null; }
    if (payments !== null) { repay = dollars(payments * payment); days = null; }

    if (borrow === null && per100 !== null && payments === null) { borrow = 100; repay = 100 + per100; }
    else if (borrow !== null && repay === null && per100 !== null) repay = dollars(borrow + borrow * per100 / 100);
    else if (borrow !== null && repay === null && fee !== null) repay = dollars(borrow + fee);
    // Numbers that don't fit together were matched wrongly: say nothing.
    if (borrow !== null && repay !== null && (repay < borrow || repay > borrow * 20)) return null;
    const extra = borrow !== null && repay !== null ? dollars(repay - borrow) : null;

    let apr = null;
    let aprStated = false;
    if (!APR_RANGE.test(lower)) for (const p of STATED_APR) {
      const v = valueOf(p, lower);
      if (v !== null && v <= 3000) { apr = v; aprStated = true; break; }
    }
    if (apr === null && extra !== null) {
      if (payments !== null && every) apr = solveApr(borrow, payment, payments, { week: 7, '2 weeks': 14, month: 365 / 12 }[every]);
      else if (payments === null && days) apr = extra / borrow * 365 / days * 100;
      if (apr !== null) apr = apr >= 10 ? Math.round(apr) : Math.round(apr * 10) / 10;
    }
    if (apr === null && later && payments !== null && /\binterest[- ]free\b|\bno interest\b|\b0% (interest|apr)\b/.test(lower)) apr = 0;

    // Worth saying only with a real number: a rate, what it costs on top, or the total of the payments.
    if (apr === null && extra === null && payments === null) return null;
    return { kind: later && !/\b(payday|cash advance|title loan)\b/.test(lower) ? 'pay_later' : 'loan', borrow, repay, extra, days, payments, payment, every, apr, aprStated };
  }

  core.costRules = { findSubscription, findLoan, solveApr, PER_YEAR };
  if (typeof module !== 'undefined') module.exports = core.costRules;
})();

// explain.js: turns an analyzer result into the words the warning interface shows.
// ONE place for headlines, icons, and advice, so the same result always reads the same
// no matter which adapter (webpage, link click, email) supplied the evidence.
// It decides nothing about risk; it only describes the verdict it is given.

const Explain = (() => {
  const VERDICTS = {
    block: { icon: '🛑', label: 'DANGER', headline: 'Stop. This is dangerous.', why: 'Why we stopped you' },
    warn: { icon: '⚠️', label: 'CAUTION', headline: 'Stop and check this first', why: 'Why we\'re warning you' },
    // "warn" with VERIFY_INDEPENDENTLY: weaker signs. Shown, but it never stops a click.
    check: { icon: '⚠️', label: 'BE CAREFUL', headline: 'Be careful: check this first', why: 'What we noticed' },
    no_warning_signs: {
      icon: '✅', label: 'NO WARNING SIGNS', headline: 'No warning signs found', why: 'What we checked',
      note: 'This does not prove it is safe. Never share passwords or bank details unless you are sure.',
    },
    unknown: { icon: '❔', label: 'NOT CHECKED', headline: 'We could not check this', why: 'What happened', note: 'Be careful, and ask someone you trust if you are unsure.' },
  };

  const ACTIONS = {
    GO_BACK: 'Close this page and go back to safety.',
    VERIFY_INDEPENDENTLY: 'Check with the company or a person you trust, using a phone number or website you already know.',
    DO_NOT_ENTER_INFO: 'Do not enter passwords, card numbers, or other private information.',
    NONE: '',
  };
  // In Gmail there is no page to close: what to do with an email instead.
  const EMAIL_ACTIONS = {
    GO_BACK: 'Do not click any links in this email. Do not reply, and never send money, gift cards, or passwords. Ask someone you trust before doing anything.',
    VERIFY_INDEPENDENTLY: 'Do not click links unless you were expecting this email. If it says it is from a company, call them using the number on your card or bill, not a number in this email.',
  };

  // The analyzer's result (docs/interfaces.md), with anything malformed made harmless.
  const VERDICT_NAMES = ['block', 'warn', 'no_warning_signs', 'unknown'];
  function normalize(result) {
    if (!result || typeof result !== 'object') return { verdict: 'unknown', reasons: [], recommendedAction: 'NONE' };
    const verdict = VERDICT_NAMES.includes(result.verdict) ? result.verdict : 'unknown';
    const reasons = (Array.isArray(result.reasons) ? result.reasons : []).filter(r => r && typeof r === 'object')
      .map(r => ({ code: String(r.code || ''), title: String(r.title || ''), explanation: String(r.explanation || r.title || '') }));
    return { verdict, reasons, recommendedAction: typeof result.recommendedAction === 'string' ? result.recommendedAction : '' };
  }

  // The transaction check (content/payment-guard.js): the same card, worded by threat level.
  // Icon AND word for every level, never colour alone, and LOW never says "safe".
  const PAYMENT_LEVELS = {
    low: { icon: '🟢', label: 'THREAT LEVEL: LOW', headline: 'This looks like a known store', why: 'What we checked' },
    medium: { icon: '🟡', label: 'THREAT LEVEL: MEDIUM', headline: 'Check this store before you pay', why: 'Why we\'re warning you' },
    high: { icon: '🛑', label: 'THREAT LEVEL: HIGH', headline: 'Stop. This may be a fake store.', why: 'Why we\'re warning you' },
  };
  const NEVER_PAY = 'Never pay with gift cards, wire transfers, crypto, or Zelle.';
  const PAYMENT_ADVICE = {
    low: host => `Before you pay, check that the address bar says ${host}. Paying with a credit card gives you the most protection if something goes wrong.`,
    medium: () => `Check the website address carefully, and look up reviews of this store from other people. Pay with a credit card, not a gift card, debit card, or bank transfer. If anything feels wrong, stop. ${NEVER_PAY}`,
    GO_BACK: () => `Don't pay here. Go back. If you think the store is real, call it using the number on its real website or on your card statement, not a number on this page. ${NEVER_PAY}`,
    DO_NOT_ENTER_INFO: () => `Do not enter your card number here. If you think the store is real, call it using the number on its real website or on your card statement, not a number on this page. ${NEVER_PAY}`,
  };

  // Before you send money (content/payment-guard.js, core/money-rules.js). First a question: the
  // website is usually real, so only the person can say whether someone is talking them into this.
  const MONEY_ASK = {
    transfer: 'Is someone telling you to send this money?',
    crypto: 'Is someone telling you to buy or send crypto?',
    gift_cards: 'Is someone telling you to buy gift cards?',
  };
  const MONEY_SIGNS = {
    TOLD: 'Someone called, texted, or emailed and told you to do this.',
    FEAR: 'They said your money is in danger, or you\'ll be in trouble.',
    SECRET: 'They told you to hurry, keep it secret, or lie to your bank.',
    MET_ONLINE: 'It\'s for someone you have only met online.',
    CARD_NUMBERS: 'They want you to read or send them the numbers on the cards.',
  };
  const MONEY_STOP = {
    transfer: 'Stop. Don\'t send this money.',
    crypto: 'Stop. Don\'t buy or send this crypto.',
    gift_cards: 'Stop. Don\'t buy these gift cards.',
  };
  const MONEY_ADVICE = 'Hang up, or stop replying. Then call your bank on the number on the back of your card, or call someone you trust, and tell them what happened. Take your time: a real company will wait.';

  function describeMoney(r, money) {
    const kind = Object.prototype.hasOwnProperty.call(MONEY_ASK, money.kind) ? money.kind : 'transfer';
    const base = { verdict: r.verdict, more: [], note: '', canContinue: true };
    if (r.recommendedAction === 'GO_BACK') {
      return { ...base, icon: '🛑', label: 'STOP', headline: MONEY_STOP[kind], whyHeading: 'Why we\'re warning you', top: r.reasons, advice: MONEY_ADVICE, severity: 'high' };
    }
    const signs = kind === 'gift_cards' ? ['TOLD', 'CARD_NUMBERS', 'FEAR', 'SECRET'] : ['TOLD', 'FEAR', 'SECRET', 'MET_ONLINE'];
    return {
      ...base, icon: '✋', label: 'ONE QUESTION FIRST', headline: MONEY_ASK[kind], whyHeading: 'Is any of this happening?',
      top: signs.map(code => ({ code, title: '', explanation: MONEY_SIGNS[code] })),
      advice: '', // the buttons are the answer; anything more pushes "No" off a small screen
      severity: 'medium',
    };
  }

  // What a subscription or a loan really costs (content/cost-guard.js, core/cost-rules.js).
  // Facts, not a warning: it never says "scam" or "danger", and never tells anyone not to buy.
  const usd = n => `$${n.toLocaleString('en-US', { minimumFractionDigits: Number.isInteger(n) ? 0 : 2, maximumFractionDigits: 2 })}`;
  const day = time => new Date(time).toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
  const howLong = days => (days % 30 === 0 && days >= 60 ? `${days / 30} months` : days % 365 === 0 ? `${days / 365 === 1 ? '1 year' : `${days / 365} years`}` : days === 1 ? '1 day' : `${days} days`);
  const DAY_MS = 24 * 60 * 60 * 1000;
  const card = (label, headline, reasons, advice, severity) => ({
    verdict: 'cost', icon: '💵', label, headline, whyHeading: 'What this means',
    top: reasons.filter(Boolean).map(explanation => ({ code: '', title: '', explanation })), more: [], advice, note: '', canContinue: true, severity,
  });

  function describeSubscription(s, now) {
    const price = s.price !== null ? `${usd(s.price)} every ${s.period}` : null;
    const start = s.introPrice === 0 ? 'Free' : s.introPrice !== null ? usd(s.introPrice) : '';
    const headline = !s.trial ? `This charges you ${price}`
      : `${start}${s.trialDays ? ` for ${howLong(s.trialDays)}` : ' at first'}, then ${price || 'it charges you'}`;
    return card('BEFORE YOU SIGN UP', headline, [
      s.perYear !== null && s.period !== 'year' ? `That is about ${usd(Math.round(s.perYear))} a year.` : null,
      s.price === null ? 'This page doesn\'t make the later price clear. Find it before you type your card number.' : null,
      'It keeps charging your card until you cancel it yourself.',
      s.trial && s.trialDays ? `If you don't want to keep it, cancel before ${day(now + s.trialDays * DAY_MS)}.` : null,
    ], '', 'medium');
  }

  function describeLoan(l) {
    const about = l.aprStated ? '' : 'about ';
    const high = l.apr !== null && l.apr >= 36;
    const schedule = l.payments ? `${l.payments} payments of ${usd(l.payment)}` : '';
    const headline = l.borrow !== null && l.repay !== null ? `Borrow ${usd(l.borrow)}, pay back ${usd(l.repay)}`
      : schedule ? `${schedule}: ${usd(l.repay)} in all` : `This costs ${about}${l.apr.toLocaleString('en-US')}% a year`;
    const rate = l.apr === null || (l.apr === 0 && !l.extra) ? null
      : `${l.borrow === null && !schedule ? '' : `That is ${about}${l.apr.toLocaleString('en-US')}% a year. `}Credit cards are usually between 12% and 30%.`;
    return card('WHAT THIS REALLY COSTS', headline, [
      l.extra ? `Borrowing the money costs you ${usd(l.extra)}${schedule ? ` (${schedule})` : l.days ? ` for ${howLong(l.days)}` : ''}.` : null,
      rate,
      l.apr === 0 ? 'There is no extra cost if every payment is on time. Ask what a late payment costs.' : null,
    ], high ? 'Before you borrow, ask a credit union. Many offer small loans at 28% a year or less.'
      : l.extra ? 'We worked this out from the words on this page. Ask for the total in writing before you sign.' : '', high || l.extra ? 'medium' : 'low'); // green only when it costs nothing extra
  }

  const describeCost = (kind, cost, now) => (kind === 'loan' ? describeLoan(cost) : describeSubscription(cost, now));
  // After "Remind me". answer = { remindOn } from the service worker, or null if it couldn't be saved.
  const describeSaved = answer => (answer
    ? card('SAVED ON THIS COMPUTER', answer.remindOn ? `We'll remind you on ${day(answer.remindOn)}` : 'Added to your subscriptions', [answer.remindOn ? 'You\'ll see it on that day, or the next time you use Chrome before the charge.' : 'You can see them all, and what they cost a year, from the Granblock button.'], '', 'low')
    : card('NOT SAVED', 'We couldn\'t save this reminder', ['Write the date on your calendar instead.'], '', 'medium'));
  const describeReminder = () => card('REMINDER', 'A subscription is about to charge you', ['Look now, while you can still cancel it.'], '', 'medium');

  function describePayment(r, maxTop, payment) {
    const level = PAYMENT_LEVELS[payment.level] ? payment.level : (r.verdict === 'no_warning_signs' ? 'medium' : 'high');
    const v = PAYMENT_LEVELS[level];
    const host = String(payment.host || '').replace(/^www\./, '').replace(/:\d+$/, '');
    const reasons = level === 'low'
      ? [{ code: 'KNOWN_STORE', title: 'Known store', explanation: `This website (${host}) belongs to ${payment.store || 'a well-known store'}, a ${payment.service ? 'company' : 'store'} we know.` }]
      : r.reasons;
    let advice = PAYMENT_ADVICE.medium();
    if (level === 'low') advice = PAYMENT_ADVICE.low(host);
    else if (level === 'high') advice = (PAYMENT_ADVICE[r.recommendedAction] || PAYMENT_ADVICE.GO_BACK)();
    return {
      verdict: r.verdict,
      icon: v.icon,
      label: v.label,
      headline: r.verdict === 'block' ? 'Stop. This is a known dangerous website.'
        : level === 'low' && payment.service ? `This looks like the real ${payment.store} website` : v.headline,
      whyHeading: v.why,
      top: reasons.slice(0, maxTop),
      more: reasons.slice(maxTop),
      advice,
      note: '',
      canContinue: level === 'high' && r.verdict === 'warn', // never for "block"; LOW and MEDIUM never hold anything
      severity: level,
      threatLevel: level,
    };
  }

  // describe(result) -> everything the interface needs.
  // Only the most important `maxTop` reasons are in `top`; the rest are in `more`.
  // where: 'email' for the Gmail panel (different advice: there is no page to leave);
  //        'payment' for the transaction check, with payment = { level, store, service, host } from checkPayment();
  //        'money' before sending money, with payment = { kind } from checkMoneyMove().
  function describe(result, maxTop = 3, where = '', payment = null) {
    const r = normalize(result);
    if (where === 'payment' && payment && r.verdict !== 'unknown') return describePayment(r, maxTop, payment);
    if (where === 'money' && payment && r.verdict === 'warn') return describeMoney(r, payment);
    const v = r.verdict === 'warn' && r.recommendedAction === 'VERIFY_INDEPENDENTLY' ? VERDICTS.check : VERDICTS[r.verdict];
    const actions = where === 'email' ? { ...ACTIONS, ...EMAIL_ACTIONS } : ACTIONS;
    const action = Object.prototype.hasOwnProperty.call(actions, r.recommendedAction) ? actions[r.recommendedAction] : '';
    return {
      verdict: r.verdict,
      icon: v.icon,
      label: v.label,
      headline: v.headline,
      whyHeading: v.why,
      top: r.reasons.slice(0, maxTop),
      more: r.reasons.slice(maxTop),
      advice: action || v.note || '',
      note: v.note || '',
      canContinue: r.verdict === 'warn', // never for "block"
      severity: r.verdict === 'block' ? 'high' : r.verdict === 'warn' ? 'medium' : r.verdict === 'no_warning_signs' ? 'low' : 'unknown',
    };
  }

  // The words read aloud: headline, the top reasons, then what to do.
  function spokenText(model) {
    return [model.headline + '.', ...model.top.map(r => r.explanation), model.advice].filter(Boolean).join(' ');
  }

  return { describe, describeCost, describeSaved, describeReminder, normalize, spokenText, VERDICTS, ACTIONS, PAYMENT_LEVELS };
})();

// Lets tests load this file with Node. Chrome ignores this.
if (typeof module !== 'undefined') {
  module.exports = Explain;
}

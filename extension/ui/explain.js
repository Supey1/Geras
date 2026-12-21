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

  function describePayment(r, maxTop, payment) {
    const level = PAYMENT_LEVELS[payment.level] ? payment.level : (r.verdict === 'no_warning_signs' ? 'medium' : 'high');
    const v = PAYMENT_LEVELS[level];
    const host = String(payment.host || '').replace(/^www\./, '').replace(/:\d+$/, '');
    const reasons = level === 'low'
      ? [{ code: 'KNOWN_STORE', title: 'Known store', explanation: `This website (${host}) belongs to ${payment.store || 'a well-known store'}, a store we know.` }]
      : r.reasons;
    let advice = PAYMENT_ADVICE.medium();
    if (level === 'low') advice = PAYMENT_ADVICE.low(host);
    else if (level === 'high') advice = (PAYMENT_ADVICE[r.recommendedAction] || PAYMENT_ADVICE.GO_BACK)();
    return {
      verdict: r.verdict,
      icon: v.icon,
      label: v.label,
      headline: r.verdict === 'block' ? 'Stop. This is a known dangerous website.' : v.headline,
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
  //        'payment' for the transaction check, with payment = { level, store, host } from checkPayment().
  function describe(result, maxTop = 3, where = '', payment = null) {
    const r = normalize(result);
    if (where === 'payment' && payment && r.verdict !== 'unknown') return describePayment(r, maxTop, payment);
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

  return { describe, normalize, spokenText, VERDICTS, ACTIONS, PAYMENT_LEVELS };
})();

// Lets tests load this file with Node. Chrome ignores this.
if (typeof module !== 'undefined') {
  module.exports = Explain;
}

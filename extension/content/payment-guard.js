// payment-guard.js: the transaction check, in the page. Runs on ordinary websites (not Gmail), main page only.
//
// It notices the moment someone is about to PAY:
//   - a click on a button such as "Place order", "Pay now", "Buy now", "Complete purchase"
//   - submitting a form that has a card box (Enter in a card box counts too)
//   - the first time on a page they click into a card box ("entering card details")
// and every time, shows the warning card with a threat level:
//   LOW     a known store (no_warning_signs): a small, calm card. It NEVER stops the click.
//   MEDIUM  a store we don't know (warn + VERIFY_INDEPENDENTLY): a card with the reasons. Doesn't stop the click.
//   HIGH    scam signs (warn + GO_BACK / DO_NOT_ENTER_INFO, or block): the click is held, and a covering
//           card asks the person to go back or, if they choose, continue.
// Which level it is comes from the engine (checkPayment in rules.js, core/payment-rules.js). This
// file decides nothing about scams; it only collects evidence and shows what comes back.
//
// It also notices the moment before money is SENT: to a person, as crypto, or on gift cards
// (checkMoneyMove, core/money-rules.js). There the website is usually real (your own bank), so the
// click is held and we ask one question: is someone telling you to do this?
//   "No"               carries on, and isn't asked again on this page for a while
//   "Yes, or not sure" shows what to do instead; the person can still choose to continue
// The answer stays in this page: it is never saved or sent.
//
// Privacy: it never reads what anyone typed. Card boxes are recognized by their kind and name
// only (PageScanner.isPaymentField), never their value; a button's label is its own words.
// Nothing here is saved or sent anywhere.
//
// Limits: a page's own script can take payment without a click we can see (for example a
// "Buy with one click" handled entirely by the website), and card boxes inside another website's
// frame (most card processors) can't be seen. The "Place order" button on the page itself still is.

(() => {
  'use strict';

  // Words on buttons that mean "pay now". Matched on the button's own label only.
  const PAY_WORDS = /\b(place (your |my )?order|pay now|pay (securely|today)|pay \$?\s?\d[\d,.]*|buy (it )?now|complete (your |my )?(purchase|order|payment|checkout)|submit (your )?(payment|order)|confirm (and pay|(your )?(order|purchase|payment))|make (a )?payment|send payment|proceed to payment|checkout now|finish (order|purchase)|pay with card)\b/i;
  const MAX_LABEL = 80;

  let fieldWarned = false;   // the card-box card shows once per page
  let passing = null;        // the one click or submit the person chose to continue with

  const label = el => {
    const text = el.localName === 'input' ? (el.value || el.getAttribute('aria-label') || '') : (el.getAttribute('aria-label') || el.textContent || '');
    return text.replace(/\s+/g, ' ').trim().slice(0, MAX_LABEL);
  };

  // The button (or button-like link) a click is on, and its words.
  function buttonOf(event) {
    for (const node of event.composedPath()) {
      if (!node || node.nodeType !== Node.ELEMENT_NODE) continue;
      if (node.id === 'email-anti-scam-warning') return null; // our own card
      const isButton = node.localName === 'button' || node.getAttribute('role') === 'button' || node.localName === 'a' ||
        (node.localName === 'input' && /^(submit|button|image)$/i.test(node.type));
      if (!isButton) continue;
      const words = label(node);
      return { el: node, words };
    }
    return null;
  }

  const hasPaymentField = root => !!root && [...root.querySelectorAll('input')].some(PageScanner.isPaymentField);
  const active = () => Settings.shouldCheckPayments(Settings.current, location.hostname);
  const asking = () => Settings.shouldAskBeforeSending(Settings.current, location.hostname);

  function evidenceFor(trigger, buttonText) {
    const page = PageScanner.snapshot();
    return { ...page, source: 'payment', context: { trigger, buttonText: buttonText || '' } };
  }

  function leave() {
    if (history.length > 1) history.back(); else location.replace('about:blank');
  }

  function report(result) {
    try {
      chrome.runtime.sendMessage({
        type: 'REPORT_FALSE_ALARM',
        report: { host: location.hostname, verdict: result.verdict, reasons: result.reasons.slice(0, 5).map(r => r.explanation), source: 'payment-check' },
      }).catch(() => {});
    } catch (e) { /* outside the extension: nowhere to save it */ }
  }

  // ---------- before sending money ----------

  const ASK_AGAIN_MS = 30 * 60 * 1000;
  let askedAt = -Infinity; // when the person last said "no, nobody is telling me to" on this page

  // A link that only opens another page ("Send money" in a bank's menu) sends nothing yet.
  const onlyNavigates = el => el.localName === 'a' && el.hasAttribute('href') && !/^(#|javascript:)/i.test(el.getAttribute('href').trim());

  function moneyMove(button, toldToSend) {
    return checkMoneyMove({
      pageUrl: location.href, pageTitle: document.title, buttonText: button.words, toldToSend,
      mainHeadings: [...document.querySelectorAll('h1')].slice(0, 3).map(h => h.textContent.replace(/\s+/g, ' ').trim().slice(0, 200)),
    });
  }

  // Many people double-click everything. The second click must never land on a "continue" button
  // that has just appeared: too soon, it only closes the card, and nothing is sent.
  const TOO_SOON_MS = 700;
  function notTooSoon(fn) {
    const shown = Date.now();
    return () => { if (Date.now() - shown > TOO_SOON_MS) fn(); };
  }

  function askBeforeSending(button, move, resume) {
    const stop = () => {
      const result = moneyMove(button, true);
      EmailAntiScamPanel.showWarning({
        result, money: { kind: result.kind }, modal: true,
        primaryLabel: 'OK, I won\'t do it',
        onContinue: notTooSoon(resume),
        links: [{ label: 'I already sent money', onClick: () => { chrome.runtime.sendMessage({ type: 'OPEN_MONEY_HELP' }).catch(() => {}); } }],
      });
    };
    EmailAntiScamPanel.showWarning({
      result: move, money: { kind: move.kind }, modal: true,
      primaryLabel: 'Yes, or not sure',
      onBack: stop,
      continueLabel: 'No, none of these. Continue',
      onContinue: notTooSoon(() => { askedAt = Date.now(); resume(); }),
      onEscape: () => {}, // nothing is sent; pressing the button again asks again
    });
  }

  // ---------- paying a store ----------

  // Shows the card for this payment moment. Returns true if the moment must be held.
  //   resume()  carries on with what the person was doing, if they choose to continue
  function check(trigger, buttonText, resume, result = checkPayment(evidenceFor(trigger, buttonText))) {
    if (result.threatLevel === 'unknown') return false; // couldn't check: never get in the way
    const hold = stopsPerson(result);
    EmailAntiScamPanel.showWarning({
      result,
      payment: { level: result.threatLevel, store: result.store, service: result.service, host: result.host },
      modal: hold,
      autoCloseMs: result.threatLevel === 'low' ? 12000 : 0,
      primaryLabel: hold ? 'Go back to safety' : 'OK',
      onBack: hold ? leave : null,
      onContinue: hold && result.verdict === 'warn' ? resume : null,
      onReport: result.verdict === 'no_warning_signs' ? null : () => report(result),
    });
    return hold;
  }

  // A form submit right after a pay click is the same payment moment: one card is enough.
  function letFormThrough(button) {
    passing = button.form || button.closest('form') || null;
    setTimeout(() => { if (passing && passing.localName === 'form') passing = null; }, 0);
  }

  function onClick(event) {
    if (!active() && !asking()) return;
    if (event.type === 'auxclick' && event.button !== 1) return;
    const button = buttonOf(event);
    if (!button) return;
    // The person chose "Continue anyway": this is our own replay of their click.
    if (passing === button.el) { letFormThrough(button.el); return; }
    if (!event.isTrusted) return; // a page's own a.click() is not the person paying
    const resume = () => { passing = button.el; button.el.click(); };
    const hold = () => { event.preventDefault(); event.stopImmediatePropagation(); };

    // A fake store is the bigger danger, so its warning comes first. Then the question about
    // sending money. Then the calm card for an ordinary payment.
    const payment = active() && PAY_WORDS.test(button.words) ? checkPayment(evidenceFor('button', button.words)) : null;
    if (!(payment && stopsPerson(payment)) && asking() && Date.now() - askedAt > ASK_AGAIN_MS && !onlyNavigates(button.el)) {
      const move = moneyMove(button, false);
      if (move) { hold(); askBeforeSending(button, move, resume); return; }
    }
    if (!payment) return;
    if (check('button', button.words, resume, payment)) { hold(); return; }
    letFormThrough(button.el);
  }

  function onSubmit(event) {
    const form = event.target;
    if (!active() || !form || form.localName !== 'form') return;
    if (passing === form) { passing = null; return; }
    if (!hasPaymentField(form)) return;
    const submitter = event.submitter || null;
    const hold = check('submit', submitter ? label(submitter) : '', () => {
      passing = form;
      if (typeof form.requestSubmit === 'function') form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
      else form.submit();
    });
    if (hold) { event.preventDefault(); event.stopImmediatePropagation(); }
  }

  function onFocus(event) {
    if (fieldWarned || !event.isTrusted || !active()) return;
    const field = event.composedPath()[0];
    if (!field || field.localName !== 'input' || !PageScanner.isPaymentField(field)) return;
    fieldWarned = true;
    const hold = check('payment_field', '', () => field.focus());
    if (hold) field.blur();
  }

  document.addEventListener('click', onClick, true);
  document.addEventListener('auxclick', onClick, true);
  document.addEventListener('submit', onSubmit, true);
  document.addEventListener('focusin', onFocus, true);
})();

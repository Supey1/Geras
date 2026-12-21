// cost-guard.js: what will this really cost? Shows the true price of a subscription that starts
// free or cheap, and of borrowing money. Runs on ordinary websites (not Gmail), main page only.
//
// These are facts, not warnings: most subscriptions and loans are honest. So:
//   - on a page with a card box (or a loan page), a card in the corner says what it costs. Nothing stops.
//   - pressing "Start free trial" (or a loan's "Apply") before that card was shown holds the click
//     ONCE, because the page is about to go away and this is the only chance to offer a reminder.
//   - a scam warning always comes first: this never covers one.
// The numbers come from checkCosts (rules.js, core/cost-rules.js), from the page's own words.
//
// "Remind me" saves the website's name, the price, how often, and the date, on this computer
// (subscriptions.js). Nothing is saved unless the person presses it. Nothing typed is ever read.

(() => {
  'use strict';

  const SIGN_UP = /\b((start|begin|try|get|claim|activate|unlock)\b.{0,25}\b(free|trial)\b|try (it )?(for )?free|subscribe|(start|activate|confirm|get|buy) (my |your |a )?(membership|subscription|plan)|become a member|join (now|today)|agree (and|&) (continue|subscribe))\b/i;
  // These also buy ordinary things, so they count only when the page says today's total IS the trial price.
  const PAY = /\b(agree (and|&) pay|place (your |my )?order|pay now|buy now|complete (your |my )?(purchase|order|checkout))\b/i;
  const BORROW = /\b(apply( now| today)?|get (my |your )?(cash|money|loan|funds)|borrow( now)?|request (my |your |a )?(cash|loan|money)|accept (loan|offer|and sign)|continue with (affirm|klarna|afterpay|sezzle|zip)|pay (in (4|four)|later)|(affirm|klarna|afterpay|sezzle))\b/i;
  const active = () => Settings.shouldShowCosts(Settings.current, location.hostname);
  const HIGH_APR = 36;

  const shown = new Set(); // 'subscription' | 'loan': each at most once per page
  let unanswered = null;   // a corner card that another card replaced: shown again when that one closes
  let passing = null;      // our own replay of a click the person continued with

  const hasCardBox = () => [...document.querySelectorAll('input')].some(PageScanner.isPaymentField);
  const read = () => checkCosts(PageScanner.snapshot());

  function saveReminder(sub) {
    return chrome.runtime.sendMessage({ type: 'SAVE_SUBSCRIPTION', subscription: { price: sub.price, period: sub.period, trial: sub.trial, trialDays: sub.trialDays } })
      .catch(() => null);
  }

  // Clicking into the card box shows the "check this store" card, which takes this one's place.
  // The price still matters, so it comes back afterwards.
  const comeBack = kind => () => { unanswered = kind; look(); };

  // hold: { resume } when a click is waiting, or null for a card in the corner.
  function showSubscription(sub, hold) {
    shown.add('subscription');
    const save = async then => {
      const answer = await saveReminder(sub);
      if (then) then();
      else {
        EmailAntiScamPanel.showWarning({
          model: Explain.describeSaved(answer && answer.ok ? answer : null), kind: 'cost', modal: false, autoCloseMs: 12000, primaryLabel: 'OK',
          links: [{ label: 'See my subscriptions', onClick: () => { chrome.runtime.sendMessage({ type: 'OPEN_SUBSCRIPTIONS' }).catch(() => {}); } }],
        });
      }
    };
    const model = Explain.describeCost('subscription', sub, Date.now());
    const saveLabel = sub.trialDays ? 'Remind me before it charges' : 'Add to my subscriptions';
    EmailAntiScamPanel.showWarning(hold ? {
      model, kind: 'cost', modal: true,
      primaryLabel: sub.trialDays ? 'Remind me, and continue' : 'Add to my list, and continue',
      onBack: PageButtons.notTooSoon(() => save(hold.resume)),
      continueLabel: 'Continue without a reminder',
      onContinue: PageButtons.notTooSoon(hold.resume),
      links: [{ label: 'Go back', close: true }],
      onEscape: () => {},
    } : { model, kind: 'cost', modal: false, primaryLabel: saveLabel, onBack: () => save(null), onReplaced: comeBack('subscription') });
  }

  function showLoan(loan, hold) {
    shown.add('loan');
    EmailAntiScamPanel.showWarning({
      model: Explain.describeCost('loan', loan, Date.now()), kind: 'cost', modal: !!hold,
      primaryLabel: hold ? 'Go back' : 'OK',
      ...(hold ? { continueLabel: 'I\'ve read this. Continue', onContinue: PageButtons.notTooSoon(hold.resume), onEscape: () => {} } : { onReplaced: comeBack('loan') }),
    });
  }

  // Costs money on top, or a rate well above a credit card's.
  const costsExtra = loan => (loan.extra !== null && loan.extra > 0) || (loan.apr !== null && loan.apr >= HIGH_APR);

  // The card in the corner, when the page is ready. Never over another card.
  let waiting = null;
  function look() {
    if (!active()) return;
    if (EmailAntiScamPanel.showing()) {
      clearTimeout(waiting);
      if (EmailAntiScamPanel.showing() === 'calm') waiting = setTimeout(look, 1000);
      return;
    }
    if (unanswered) { shown.delete(unanswered); unanswered = null; }
    const costs = read();
    if (costs.loan && costs.loan.kind === 'loan' && costsExtra(costs.loan) && !shown.has('loan')) { showLoan(costs.loan, null); return; }
    if (costs.subscription && !shown.has('subscription') && hasCardBox()) showSubscription(costs.subscription, null);
  }

  function onClick(event) {
    if (!active()) return;
    const button = PageButtons.buttonOf(event);
    if (!button) return;
    if (passing === button.el) { passing = null; return; }
    if (!event.isTrusted || PageButtons.onlyNavigates(button.el)) return;
    const pay = PAY.test(button.words) && !SIGN_UP.test(button.words);
    const signUp = (pay || SIGN_UP.test(button.words)) && !shown.has('subscription');
    const borrow = BORROW.test(button.words) && !shown.has('loan');
    if ((!signUp && !borrow) || EmailAntiScamPanel.showing() === 'warning') return;
    const costs = read();
    const hold = { resume: () => { passing = button.el; button.el.click(); } };
    const sub = costs.subscription;
    if (signUp && sub && sub.trial && (!pay || (sub.dueToday !== null && sub.dueToday === sub.introPrice))) showSubscription(sub, hold);
    else if (borrow && costs.loan && costsExtra(costs.loan)) showLoan(costs.loan, hold);
    else {
      if (borrow && costs.loan) showLoan(costs.loan, null); // "4 payments of $25, no extra": good to know, nothing to stop
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  document.addEventListener('click', onClick, true);
  // Checkout pages often fill themselves in after loading.
  Settings.ready.then(() => { for (const ms of [1200, 4000]) setTimeout(look, ms); });
  document.addEventListener('focusin', event => {
    const field = event.composedPath()[0];
    if (event.isTrusted && field && field.localName === 'input' && PageScanner.isPaymentField(field)) setTimeout(look, 0);
  }, true);
})();

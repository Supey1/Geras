// money-rules.js: "before you send money". Is the person about to send money in a way that can't
// be taken back: to another person, as crypto, or on gift cards?
//
// The other checks ask whether a WEBSITE is fake. The costliest scams use real ones: someone on the
// phone talks the person into sending the money themselves, from their real bank, or into buying
// real gift cards at a real store. Nothing on the page looks wrong, so no rule can spot it. The one
// thing that gives it away is what is happening off the screen, so we ask.
//
//   moneyMove(page, input)  -> null, or { kind, service, words }
//     kind     'transfer'   money to a person or business (Zelle, a wire, a payment app)
//              'crypto'     buying or sending cryptocurrency
//              'gift_cards' buying gift cards
//     service  the bank or service whose real website this is, or '' if it isn't one we know
//   checkMoneyMove(page, input) -> findings
//     MONEY_LEAVES_NOW      this sends money that's very hard to get back (a note, never a scam sign)
//     TOLD_TO_SEND_MONEY    the person says someone is telling them to do it (context.toldToSend)
//
// It only reads the button's own words, the page's title and headings, and the address. Never an
// amount, a name, an account number, or anything else typed.
//
// Not covered on purpose: paying a bill, and moving money between your own accounts. Asking there
// would teach people to click the question away.

(function () {
  'use strict';
  const core = globalThis.GranblockCore = globalThis.GranblockCore || {};
  if (typeof require !== 'undefined') {
    if (!core.urlNormalizer) require('./url-normalizer.js');
    if (!(globalThis.GranblockData && globalThis.GranblockData.moneyServices)) require('../data/money-services.js');
  }
  const { isSameOrSubdomain } = core.urlNormalizer;
  const { MONEY_SERVICES } = globalThis.GranblockData.moneyServices;

  // The bank or money service this website really belongs to, or null.
  function serviceFor(hostname) {
    const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
    return MONEY_SERVICES.find(s => s.domains.some(d => isSameOrSubdomain(host, d))) || null;
  }

  const COIN = '(bitcoin|btc|crypto(currency)?|ethereum|eth|usdt|tether|usdc|solana)';
  const AMOUNT = '(\\$?[\\d,.]+ (worth )?(of |in )?)?';
  // Words clear enough to mean it on ANY website (a small bank isn't on our list).
  const ANYWHERE = {
    crypto: [new RegExp(`\\b(buy|send|withdraw) ${AMOUNT}${COIN}\\b`)],
    gift_cards: [/\b(buy|purchase|order) (an? )?(e-?)?gift ?cards?\b/],
    transfer: [
      /\bsend (the |this )?money\b/, /\bwire (the |this )?money\b/, /\bsend \$\s?\d/,
      /\bsend (with|via|using|by) (zelle|wire)\b/, /\bsend (a |the |this )?(wire|zelle)\b/,
      /\b(send|submit|schedule|confirm|make|start) (a |the |my |this )?wire( transfer)?\b/,
      /\btransfer (money|funds) to (someone|a person|another person)\b/,
    ],
  };
  // Shorter words that only mean it on a real bank's or money service's own website. The whole label
  // must match: "Send" is, "Send me a code" and "Send feedback" aren't.
  const ON_SERVICE = {
    transfer: [/^((review|agree|confirm|continue) (and|&) )?send( now| it| payment| transfer| zelle.*)?$/, /^slide to send$/, /^pay someone$/],
    crypto: [/^((review|agree|confirm|continue) (and|&) )?(buy|send|withdraw)( now| it)?$/, /^(confirm|preview) (buy|send|purchase|withdrawal)$/],
  };
  // On a page about gift cards, the buttons that buy them.
  const GIFT_CARD_PAGE = /\bgift ?cards?\b/;
  const GIFT_CARD_OTHER = /\b(balance|redeem|register|activate|return|scam|fraud)/;
  const BUY = /\b(add to (cart|bag|basket|trolley)|buy( it)? now|purchase|place (your |my )?order|check ?out|pay now)\b/;

  const matchAny = (patterns, text) => (patterns || []).some(p => p.test(text));

  function moneyMove(page, input) {
    const words = String((input.context || {}).buttonText || '').toLowerCase().replace(/[®™]/g, '').replace(/\s+/g, ' ').trim();
    if (!words) return null;
    const service = serviceFor(page.hostname);
    const found = kind => ({ kind, service: service ? service.label : '', words });
    for (const kind of ['crypto', 'gift_cards', 'transfer']) if (matchAny(ANYWHERE[kind], words)) return found(kind);
    if (service) {
      if (service.kind === 'crypto') return matchAny(ON_SERVICE.crypto, words) ? found('crypto') : null;
      return matchAny(ON_SERVICE.transfer, words) ? found('transfer') : null;
    }
    const about = [input.pageTitle || '', ...((input.context || {}).mainHeadings || [])].join('\n').toLowerCase();
    if (GIFT_CARD_PAGE.test(about) && !GIFT_CARD_OTHER.test(about) && BUY.test(words)) return found('gift_cards');
    return null;
  }

  function checkMoneyMove(page, input) {
    const move = moneyMove(page, input);
    if (!move) return [];
    const told = (input.context || {}).toldToSend === true;
    return [{
      code: told ? 'TOLD_TO_SEND_MONEY' : 'MONEY_LEAVES_NOW',
      subject: 'page',
      data: { kind: move.kind, service: move.service },
      evidence: { kind: 'text', value: move.words },
    }];
  }

  core.moneyRules = { MONEY_SERVICES, serviceFor, moneyMove, checkMoneyMove };
  if (typeof module !== 'undefined') module.exports = core.moneyRules;
})();

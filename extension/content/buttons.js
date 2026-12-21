// buttons.js: which button is a click on, and what does it say? Shared by payment-guard.js and
// cost-guard.js. It reads a button's own words only, never what someone typed.

const PageButtons = (() => {
  'use strict';
  const MAX_LABEL = 80;

  const label = el => {
    const text = el.localName === 'input' ? (el.value || el.getAttribute('aria-label') || '') : (el.getAttribute('aria-label') || el.textContent || '');
    return text.replace(/\s+/g, ' ').trim().slice(0, MAX_LABEL);
  };

  // The button (or button-like link) a click is on, and its words. null if it isn't on one, or it's on our own card.
  function buttonOf(event) {
    for (const node of event.composedPath()) {
      if (!node || node.nodeType !== Node.ELEMENT_NODE) continue;
      if (node.id === 'email-anti-scam-warning') return null;
      const isButton = node.localName === 'button' || node.getAttribute('role') === 'button' || node.localName === 'a' ||
        (node.localName === 'input' && /^(submit|button|image)$/i.test(node.type));
      if (isButton) return { el: node, words: label(node) };
    }
    return null;
  }

  // A link that only opens another page does nothing yet ("Send money" or "Start free trial" in a menu).
  const onlyNavigates = el => el.localName === 'a' && el.hasAttribute('href') && !/^(#|javascript:)/i.test(el.getAttribute('href').trim());

  // Many people double-click everything. The second click must never land on a "continue" button
  // that has just appeared: too soon, it only closes the card, and nothing else happens.
  const TOO_SOON_MS = 700;
  function notTooSoon(fn) {
    const shown = Date.now();
    return () => { if (Date.now() - shown > TOO_SOON_MS) fn(); };
  }

  return { label, buttonOf, onlyNavigates, notTooSoon };
})();

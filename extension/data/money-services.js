// money-services.js: DATA for the "before you send money" check (core/money-rules.js).
//
//   MONEY_SERVICES  real banks, money-transfer services, and crypto exchanges, with their OWN websites.
//     kind 'bank'      a bank, credit union, or brokerage
//          'transfer'  sends money to a person (Zelle, Venmo, Western Union...)
//          'crypto'    buys or sends cryptocurrency
//
// The website being real is exactly the point: scammers get people to send the money themselves,
// from their real bank. So on these websites the check doesn't ask "is this website fake?" but
// "is someone telling you to send this?".
//
// These are facts, not rules. A wrong domain here would make a fake bank look real, so check
// every entry on the company's own website before adding it, and add a test (tests/money.test.js).
// A bank that isn't listed still gets the check on buttons with clear words ("Send money").

(function () {
  'use strict';
  const data = globalThis.GranblockData = globalThis.GranblockData || {};

  const MONEY_SERVICES = [
    { label: 'Chase', kind: 'bank', domains: ['chase.com'] },
    { label: 'Bank of America', kind: 'bank', domains: ['bankofamerica.com', 'bofa.com'] },
    { label: 'Wells Fargo', kind: 'bank', domains: ['wellsfargo.com'] },
    { label: 'Citi', kind: 'bank', domains: ['citi.com'] },
    { label: 'Capital One', kind: 'bank', domains: ['capitalone.com'] },
    { label: 'U.S. Bank', kind: 'bank', domains: ['usbank.com'] },
    { label: 'PNC', kind: 'bank', domains: ['pnc.com'] },
    { label: 'Truist', kind: 'bank', domains: ['truist.com'] },
    { label: 'TD Bank', kind: 'bank', domains: ['td.com', 'tdbank.com'] },
    { label: 'Navy Federal', kind: 'bank', domains: ['navyfederal.org'] },
    { label: 'USAA', kind: 'bank', domains: ['usaa.com'] },
    { label: 'Ally', kind: 'bank', domains: ['ally.com'] },
    { label: 'Discover', kind: 'bank', domains: ['discover.com'] },
    { label: 'American Express', kind: 'bank', domains: ['americanexpress.com'] },
    { label: 'Charles Schwab', kind: 'bank', domains: ['schwab.com'] },
    { label: 'Fidelity', kind: 'bank', domains: ['fidelity.com'] },

    { label: 'Zelle', kind: 'transfer', domains: ['zellepay.com', 'zelle.com'] },
    { label: 'Venmo', kind: 'transfer', domains: ['venmo.com'] },
    { label: 'Cash App', kind: 'transfer', domains: ['cash.app'] },
    { label: 'PayPal', kind: 'transfer', domains: ['paypal.com'] },
    { label: 'Western Union', kind: 'transfer', domains: ['westernunion.com'] },
    { label: 'MoneyGram', kind: 'transfer', domains: ['moneygram.com'] },

    { label: 'Coinbase', kind: 'crypto', domains: ['coinbase.com'] },
    { label: 'Kraken', kind: 'crypto', domains: ['kraken.com'] },
    { label: 'Gemini', kind: 'crypto', domains: ['gemini.com'] },
    { label: 'Crypto.com', kind: 'crypto', domains: ['crypto.com'] },

    // Fictional, for the practice page and the browser tests (tests/pages/send-money.html).
    { label: 'First Granblock Bank', kind: 'bank', domains: ['first-granblock-bank.localhost', 'first-granblock-bank.example'], demo: true },
  ];

  data.moneyServices = { MONEY_SERVICES };
  if (typeof module !== 'undefined') module.exports = data.moneyServices;
})();

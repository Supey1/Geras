// stores.js: DATA for the transaction check (core/payment-rules.js).
//
//   KNOWN_STORES        big, well-known stores and checkouts. Paying on one of their OWN
//                       websites gets the LOW threat level: a calm card that never stops a click.
//   PAYMENT_PROCESSORS  companies that take card payments FOR other shops. A small shop's card
//                       form that sends to one of these is normal, not "sent to another website".
//   DEMO_STORES         fictional stores for the practice pages and the demo video. Their
//                       addresses can only ever be your own computer (*.localhost) or nowhere
//                       (*.example), so listing them can't make any real website look trusted.
//
// These are facts, not rules. A wrong domain here would make a fake store look known, so check
// every entry on the store's own website before adding it, and add a test with it
// (tests/payment.test.js). Each store has the same shape as data/companies.js BRANDS, so the
// look-alike check ("wa1mart-deals.shop") works the same way for stores.

(function () {
  'use strict';
  const data = globalThis.GranblockData = globalThis.GranblockData || {};

  const KNOWN_STORES = [
    { label: 'Amazon', keys: ['amazon'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.ca', 'amazon.com.au'] },
    { label: 'Walmart', keys: ['walmart'], domains: ['walmart.com', 'walmart.ca', 'walmart.com.mx'] },
    { label: 'Target', keys: ['target'], domains: ['target.com'] },
    { label: 'Best Buy', keys: ['bestbuy'], domains: ['bestbuy.com', 'bestbuy.ca'] },
    { label: 'Costco', keys: ['costco'], domains: ['costco.com', 'costco.ca'] },
    { label: "Sam's Club", keys: ['samsclub'], domains: ['samsclub.com'] },
    { label: 'The Home Depot', keys: ['homedepot'], domains: ['homedepot.com', 'homedepot.ca'] },
    { label: "Lowe's", keys: ['lowes'], domains: ['lowes.com', 'lowes.ca'] },
    { label: 'eBay', keys: ['ebay'], domains: ['ebay.com', 'ebay.co.uk', 'ebay.ca', 'ebay.com.au'] },
    { label: 'Etsy', keys: ['etsy'], domains: ['etsy.com'] },
    { label: 'Apple', keys: ['apple'], domains: ['apple.com'] },
    { label: "Kohl's", keys: ['kohls'], domains: ['kohls.com'] },
    { label: "Macy's", keys: ['macys'], domains: ['macys.com'] },
    { label: 'Nordstrom', keys: ['nordstrom'], domains: ['nordstrom.com'] },
    { label: 'Kroger', keys: ['kroger'], domains: ['kroger.com'] },
    { label: 'CVS', keys: ['cvs'], domains: ['cvs.com'] },
    { label: 'Walgreens', keys: ['walgreens'], domains: ['walgreens.com'] },
    { label: 'Wayfair', keys: ['wayfair'], domains: ['wayfair.com'] },
    { label: 'Chewy', keys: ['chewy'], domains: ['chewy.com'] },
    { label: 'PayPal', keys: ['paypal'], domains: ['paypal.com'] },
  ];

  // Shops send card details to these on purpose. Check each one before adding it.
  const PAYMENT_PROCESSORS = [
    'stripe.com', 'paypal.com', 'braintreegateway.com', 'squareup.com', 'square.com', 'shopify.com',
    'adyen.com', 'authorize.net', 'checkout.com', 'worldpay.com', 'clover.com', 'klarna.com', 'afterpay.com', 'affirm.com',
  ];

  // Website endings that fake shops often use, on top of data/addresses.js RISKY_ENDINGS.
  // Honest small shops use them too, so this is only ever a soft sign.
  const SHOP_RISKY_ENDINGS = ['shop', 'store', 'sale', 'deals', 'bargains', 'discount', 'online'];

  // Fictional. "Granmart" is the known store in tests/pages/checkout-known-store.html.
  const DEMO_STORES = [
    { label: 'Granmart', keys: ['granmart'], domains: ['granmart.localhost', 'granmart.example'], demo: true },
  ];

  data.stores = { KNOWN_STORES, PAYMENT_PROCESSORS, DEMO_STORES, SHOP_RISKY_ENDINGS };
  if (typeof module !== 'undefined') module.exports = data.stores;
})();

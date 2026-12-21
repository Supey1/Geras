// The transaction check: what the engine says when someone is about to pay on a website.
// Run with:  node tests/payment.test.js
//
// Every rule has an example that should trigger it AND a normal one that should not.
// Threat levels (checkPayment in rules.js):
//   low     a known store's own website, no warning signs: never stops a click
//   medium  a store we don't know, or one soft sign: shown, never stops a click
//   high    a clear scam sign, or two soft signs together: the click is held
// Fictional data only: made-up stores, reserved .example / .localhost addresses, no card numbers.

const assert = require('assert');
const path = require('path');
const { analyze, checkPayment, stopsPerson } = require(path.join(__dirname, '..', 'extension', 'rules.js'));
const { validateInput, validateResult } = require('./contract.js');
const Explain = require(path.join(__dirname, '..', 'extension', 'ui', 'explain.js'));

let passed = 0;
let total = 0;
function check(name, fn) {
  total++;
  try { fn(); passed++; console.log(`PASS  ${name}`); } catch (err) { console.log(`FAIL  ${name}: ${err.message.split('\n')[0]}`); process.exitCode = 1; }
}

const CARD_FORM = action => ({ action, hasPassword: false, hasPaymentField: true });
// A checkout page's evidence, as content/payment-guard.js builds it.
function payment(pageUrl, { text = 'Order summary. Total $37.45. Card number. Expiry. Security code.', title = 'Checkout', forms, trigger = 'button', buttonText = 'Place order' } = {}) {
  return {
    source: 'payment', pageUrl, pageTitle: title, visibleText: text, links: [],
    forms: forms || [CARD_FORM(pageUrl)],
    context: { trigger, buttonText },
  };
}
const codes = r => r.reasons.map(x => x.code);
const contractOnly = r => { const { threatLevel, store, service, host, ...rest } = r; return rest; };

function level(name, evidence, wanted, { has = [], hasNot = [] } = {}) {
  check(`${name} -> ${wanted.toUpperCase()}`, () => {
    assert.deepStrictEqual(validateInput(evidence), [], 'evidence breaks the contract');
    const r = checkPayment(evidence);
    assert.deepStrictEqual(validateResult(contractOnly(r)), [], 'result breaks the contract');
    assert.strictEqual(r.threatLevel, wanted, `got ${r.threatLevel} (${codes(r).join(', ') || 'no reasons'})`);
    assert.strictEqual(stopsPerson(r), wanted === 'high', 'only HIGH may stop the click');
    for (const c of has) assert.ok(codes(r).includes(c), `missing ${c} (${codes(r).join(', ')})`);
    for (const c of hasNot) assert.ok(!codes(r).includes(c), `unexpected ${c} (${codes(r).join(', ')})`);
  });
}

// ---------- LOW: known stores ----------
for (const url of ['https://www.walmart.com/checkout', 'https://www.amazon.com/gp/buy/spc', 'https://www.target.com/checkout',
  'https://www.bestbuy.com/checkout/r/fast-track', 'https://www.paypal.com/checkoutnow?token=TEST', 'https://granmart.example/checkout-known-store.html',
  'http://granmart.localhost:8000/checkout-known-store.html']) {
  level(`known store ${new URL(url).hostname}`, payment(url), 'low');
}
check('known store: the result names the store and has no reasons (never says "safe")', () => {
  const r = checkPayment(payment('https://www.walmart.com/checkout'));
  assert.strictEqual(r.verdict, 'no_warning_signs');
  assert.strictEqual(r.recommendedAction, 'NONE');
  assert.deepStrictEqual(r.reasons, []);
  assert.strictEqual(r.store, 'Walmart');
});
level('known store with a countdown deal and an "add a gift card" box (normal at real stores)',
  payment('https://www.target.com/checkout', { text: 'Deal ends in 2 hours. Only 5 minutes left to get free delivery. Add a gift card. Gift card or discount code.' }), 'low');
level('known store card form that sends to its own payment subdomain', payment('https://www.walmart.com/checkout', { forms: [CARD_FORM('https://pay.walmart.com/submit')] }), 'low');
level('known store on a plain http page is NOT low', payment('http://www.walmart.com/checkout'), 'high', { has: ['INSECURE_FORM'] });
level('a store\'s name in the PATH is not the store', payment('https://shop.example/www.walmart.com/checkout'), 'medium', { has: ['UNKNOWN_STORE'] });
level('a known store\'s name in front of another website is not the store', payment('https://walmart.com.checkout-secure.example/pay'), 'high', { has: ['LOOKALIKE_DOMAIN'] });

// ---------- MEDIUM: stores we don't know ----------
level('small unknown shop, no scam signs', payment('https://cozy-quilts.example/checkout-unknown-shop.html'), 'medium', { has: ['UNKNOWN_STORE'] });
level('unknown shop whose card form goes to a payment processor (normal)', payment('https://cozy-quilts.example/checkout', { forms: [CARD_FORM('https://api.stripe.com/v1/tokens')] }), 'medium', { hasNot: ['CREDENTIALS_SENT_ELSEWHERE'] });
level('unknown shop, Shopify checkout', payment('https://checkout.shopify.com/12345/checkouts/abc'), 'medium');
level('unknown shop with ONE soft sign: a countdown', payment('https://cozy-quilts.example/checkout', { text: 'Only 5 minutes left to complete your order.' }), 'medium', { has: ['PRESSURE_TACTICS'] });
level('unknown shop with ONE soft sign: too-good price', payment('https://cozy-quilts.example/checkout', { text: 'Clearance: 80% off quilts.' }), 'medium', { has: ['TOO_GOOD_PRICE'] });
level('unknown shop with ONE soft sign: a .shop ending', payment('https://cozy-quilts.shop/checkout'), 'medium', { has: ['RISKY_DOMAIN_ENDING'] });
level('ordinary sale banner is not "too good" (up to 50% off)', payment('https://cozy-quilts.example/checkout', { text: 'Winter sale: up to 50% off. Only 3 left in stock.' }), 'medium', { hasNot: ['TOO_GOOD_PRICE', 'PRESSURE_TACTICS'] });
level('"gift card or discount code" box is not a risky payment method', payment('https://cozy-quilts.example/checkout', { text: 'Gift card or discount code. Apply. Pay with a gift card balance first, then your card.' }), 'medium', { hasNot: ['RISKY_PAYMENT_METHOD'] });
check('the page scanner\'s own form names (hasPayment, method, fieldCount) are understood', () => {
  const r = checkPayment(payment('https://cozy-quilts.example/checkout', { forms: [{ action: 'https://collect-payments.example/p', method: 'get', fieldCount: 3, hasPassword: false, hasPayment: true }] }));
  assert.ok(codes(r).includes('CREDENTIALS_SENT_ELSEWHERE'), codes(r).join(', '));
});
level('payment button on a page with no card box (card is in a processor\'s frame)', payment('https://cozy-quilts.example/checkout', { forms: [] }), 'medium');
level('unknown shop on your own computer (http://localhost counts as secure, as in Chrome)', payment('http://cozy-quilts.localhost:8000/checkout-unknown-shop.html'), 'medium', { hasNot: ['INSECURE_FORM'] });

// ---------- HIGH: clear scam signs (each one alone) ----------
level('look-alike store name: wa1mart-deals', payment('https://wa1mart-deals.example/checkout'), 'high', { has: ['LOOKALIKE_DOMAIN'] });
level('look-alike store name: wa1mart-deals.shop', payment('https://wa1mart-deals.shop/checkout'), 'high', { has: ['LOOKALIKE_DOMAIN'] });
level('look-alike of a store that is not a company in companies.js: bestbuy-outlet', payment('https://bestbuy-outlet.example/checkout'), 'high', { has: ['LOOKALIKE_DOMAIN'] });
level('look-alike of a store: targett misspelling', payment('https://targett.example/checkout'), 'high', { has: ['LOOKALIKE_DOMAIN'] });
level('asks for gift cards', payment('https://cozy-quilts.example/checkout', { text: 'We only accept gift cards today. Buy gift cards at any store and enter the card numbers below.' }), 'high', { has: ['RISKY_PAYMENT_METHOD'] });
level('asks for a wire transfer', payment('https://cozy-quilts.example/checkout', { text: 'Please pay by wire transfer to the account below.' }), 'high', { has: ['RISKY_PAYMENT_METHOD'] });
level('asks for crypto', payment('https://cozy-quilts.example/checkout', { text: 'Payment only via Bitcoin. Send to the wallet below.' }), 'high', { has: ['RISKY_PAYMENT_METHOD'] });
level('asks for Zelle', payment('https://cozy-quilts.example/checkout', { text: 'Send the payment through Zelle to our manager.' }), 'high', { has: ['RISKY_PAYMENT_METHOD'] });
level('card details sent to a different website', payment('https://cozy-quilts.example/checkout', { forms: [CARD_FORM('https://collect-payments.example/pay.php')] }), 'high', { has: ['CREDENTIALS_SENT_ELSEWHERE'] });
level('plain http checkout page', payment('http://cozy-quilts.example/checkout'), 'high', { has: ['INSECURE_FORM'] });
level('card form sends without encryption', payment('https://cozy-quilts.example/checkout', { forms: [CARD_FORM('http://cozy-quilts.example/pay')] }), 'high', { has: ['INSECURE_FORM'] });
level('payment page on a free website anyone can make', payment('https://quilts.github.io/checkout'), 'high', { has: ['SIGN_IN_ON_FREE_HOSTING'] });
level('payment page on a number address', payment('https://203.0.113.9/checkout'), 'high', { has: ['NUMBER_ADDRESS'] });
level('a page calling itself Walmart that is not on walmart.com', payment('https://great-prices.example/checkout', { title: 'Walmart | Checkout' }), 'high', { has: ['FAKE_SIGN_IN_PAGE'] });

// ---------- HIGH: two soft signs together ----------
level('countdown + too-good price', payment('https://cozy-quilts.example/checkout', { text: 'Liquidation sale: 90% off everything! Only 2 minutes left!' }), 'high', { has: ['TOO_GOOD_PRICE', 'PRESSURE_TACTICS'] });
level('odd ending + countdown', payment('https://cozy-quilts.xyz/checkout', { text: 'Offer expires in 09:59.' }), 'high', { has: ['RISKY_DOMAIN_ENDING', 'PRESSURE_TACTICS'] });

// ---------- the scam demo page ----------
const SCAM_TEXT = 'LIQUIDATION SALE: 90% OFF EVERYTHING! Only 2 minutes left to get this price! Offer expires in 01:59. ' +
  'Payment notice: Our card system is busy. We only accept gift cards today. Buy Granmart or Target gift cards at any store, then enter the gift card numbers below to finish.';
check('scam demo checkout: HIGH with every sign listed, the strongest first', () => {
  const r = checkPayment(payment('https://wa1mart-deals.example/checkout-scam.html', { title: 'Wa1mart Deals - Secure Checkout', text: SCAM_TEXT, forms: [CARD_FORM('https://collect-payments.example/pay.php')], buttonText: 'Complete purchase' }));
  assert.strictEqual(r.threatLevel, 'high');
  assert.strictEqual(r.recommendedAction, 'GO_BACK');
  for (const c of ['LOOKALIKE_DOMAIN', 'RISKY_PAYMENT_METHOD', 'CREDENTIALS_SENT_ELSEWHERE', 'TOO_GOOD_PRICE', 'PRESSURE_TACTICS']) assert.ok(codes(r).includes(c), `missing ${c}`);
  assert.ok(!codes(r).includes('UNKNOWN_STORE'), 'no "that doesn\'t mean it\'s fake" note next to real scam signs');
  assert.deepStrictEqual(codes(r).slice(0, 3), ['LOOKALIKE_DOMAIN', 'CREDENTIALS_SENT_ELSEWHERE', 'RISKY_PAYMENT_METHOD'], 'the strong signs come first');
  assert.ok(r.reasons.find(x => x.code === 'LOOKALIKE_DOMAIN').explanation.includes('Walmart'));
});

// ---------- known dangerous list ----------
level('page on the known-dangerous list (practice list)', payment('https://known-phish.example/checkout'), 'high', { has: ['KNOWN_THREAT'] });
check('known-dangerous page is "block": no way through', () => {
  const r = checkPayment(payment('https://known-phish.example/checkout'));
  assert.strictEqual(r.verdict, 'block');
});
level('card form sends to a known dangerous website', payment('https://cozy-quilts.example/checkout', { forms: [CARD_FORM('https://known-phish.example/collect')] }), 'high', { has: ['KNOWN_THREAT'] });
check('an online lookup match on the page counts too', () => {
  const r = checkPayment(payment('https://cozy-quilts.example/checkout'), { lookup: { status: 'match', url: 'https://cozy-quilts.example/checkout', source: { name: 'test list', trusted: false } } });
  assert.strictEqual(r.threatLevel, 'high');
  assert.ok(codes(r).includes('KNOWN_THREAT'));
});

// ---------- a card box instead of a button ----------
check('scam signs on a card box: "do not enter info"', () => {
  const r = checkPayment(payment('https://wa1mart-deals.example/checkout', { trigger: 'payment_field', buttonText: '' }));
  assert.strictEqual(r.recommendedAction, 'DO_NOT_ENTER_INFO');
});

// ---------- the words the person reads ----------
check('every new reason has plain words with the details', () => {
  const r = checkPayment(payment('https://wa1mart-deals.shop/checkout', { text: SCAM_TEXT, forms: [CARD_FORM('https://collect-payments.example/pay.php')] }));
  const by = Object.fromEntries(r.reasons.map(x => [x.code, x.explanation]));
  by.UNKNOWN_STORE = checkPayment(payment('https://cozy-quilts.example/checkout')).reasons[0].explanation;
  assert.ok(/gift cards/i.test(by.RISKY_PAYMENT_METHOD) && /can't get .*back|can.t be (gotten|got) back/i.test(by.RISKY_PAYMENT_METHOD), by.RISKY_PAYMENT_METHOD);
  assert.ok(/collect-payments\.example/.test(by.CREDENTIALS_SENT_ELSEWHERE), by.CREDENTIALS_SENT_ELSEWHERE);
  assert.ok(/too good/i.test(by.TOO_GOOD_PRICE), by.TOO_GOOD_PRICE);
  assert.ok(/cozy-quilts\.example/.test(by.UNKNOWN_STORE) && /doesn't mean it's fake/.test(by.UNKNOWN_STORE), by.UNKNOWN_STORE);
});
check('card shows the threat level as a word, and LOW never says "safe"', () => {
  for (const [url, word] of [['https://www.walmart.com/checkout', 'LOW'], ['https://cozy-quilts.example/checkout', 'MEDIUM'], ['https://wa1mart-deals.example/checkout', 'HIGH']]) {
    const r = checkPayment(payment(url));
    const model = Explain.describe(r, 3, 'payment', { level: r.threatLevel, store: r.store, host: r.host });
    assert.ok(model.label.includes(word), `${url}: ${model.label}`);
    assert.ok(!/\bsafe\b/i.test(`${model.label} ${model.headline} ${model.top.map(t => t.explanation).join(' ')}`), `${url} says "safe"`);
    assert.ok(model.advice.length > 20, 'tells the person what to do');
  }
});
check('LOW card: "This looks like a known store", names the store, cannot "continue anyway" (nothing to continue past)', () => {
  const r = checkPayment(payment('https://www.walmart.com/checkout'));
  const model = Explain.describe(r, 3, 'payment', { level: r.threatLevel, store: r.store, host: r.host });
  assert.ok(/known store/i.test(model.headline), model.headline);
  assert.ok(model.top.some(t => t.explanation.includes('Walmart')));
  assert.ok(/address bar/i.test(model.advice) && /credit card/i.test(model.advice), model.advice);
  assert.strictEqual(model.canContinue, false);
});
check('MEDIUM and HIGH advice: check the address, credit card not gift card, call the real store', () => {
  const m = Explain.describe(checkPayment(payment('https://cozy-quilts.example/checkout')), 3, 'payment', { level: 'medium' });
  assert.ok(/address/i.test(m.advice) && /credit card/i.test(m.advice) && /gift card/i.test(m.advice), m.advice);
  const h = Explain.describe(checkPayment(payment('https://wa1mart-deals.example/checkout')), 3, 'payment', { level: 'high' });
  assert.ok(/call/i.test(h.advice) && /real website/i.test(h.advice) && /gift cards/i.test(h.advice), h.advice);
  assert.strictEqual(h.canContinue, true);
});

// ---------- privacy and safety ----------
check('typed values in the evidence are ignored and never appear in the result', () => {
  const ev = payment('https://wa1mart-deals.example/checkout');
  ev.forms[0].value = '4111111111111111'; // a standard TEST card number
  ev.forms[0].cardNumber = '4111111111111111';
  const r = checkPayment(ev);
  assert.ok(!JSON.stringify(r).includes('4111'), 'a typed value leaked into the result');
});
check('the contract refuses form fields other than the allowed ones', () => {
  const ev = payment('https://cozy-quilts.example/checkout');
  ev.forms[0].cardNumber = 'x';
  assert.ok(validateInput(ev).length > 0);
});
check('malformed payment evidence never throws: "unknown", which never stops a click', () => {
  for (const bad of [{ source: 'payment' }, { source: 'payment', pageUrl: 'not a url' }, { source: 'payment', pageUrl: '', forms: 'x' }]) {
    const r = checkPayment(bad);
    assert.strictEqual(r.verdict, 'unknown');
    assert.strictEqual(r.threatLevel, 'unknown');
    assert.strictEqual(stopsPerson(r), false);
  }
  assert.strictEqual(checkPayment(null).threatLevel, 'unknown');
});
check('analyze() with source "payment" follows the contract', () => {
  const r = analyze(payment('https://cozy-quilts.example/checkout'));
  assert.deepStrictEqual(validateResult(r), []);
  assert.strictEqual(r.verdict, 'warn');
  assert.strictEqual(r.recommendedAction, 'VERIFY_INDEPENDENTLY');
});
check('the transaction check does not change how ordinary pages are judged', () => {
  const page = { source: 'webpage', pageUrl: 'https://cozy-quilts.example/checkout', pageTitle: 'Checkout', visibleText: 'Order summary', links: [], forms: [CARD_FORM('https://cozy-quilts.example/checkout')], context: {} };
  assert.strictEqual(analyze(page).verdict, 'no_warning_signs');
});
check('a huge checkout page is checked quickly', () => {
  const started = Date.now();
  checkPayment(payment('https://cozy-quilts.example/checkout', { text: 'pay with '.repeat(20000) + 'only 1 minutes left ' }));
  assert.ok(Date.now() - started < 500, `${Date.now() - started} ms`);
});

console.log(`\n${passed}/${total} payment tests passed`);

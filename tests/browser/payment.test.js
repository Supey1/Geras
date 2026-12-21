// Browser tests for the transaction check (content/payment-guard.js), in real Chromium with the real extension.
// Run with:  node tests/browser/payment.test.js   (needs Playwright: npm install)
//
// The three practice checkouts in tests/pages are served on made-up addresses (never contacted):
//   https://granmart.example/       a KNOWN store (a fictional stand-in, listed in data/stores.js DEMO_STORES)
//   https://cozy-quilts.example/    a small shop we don't know
//   https://wa1mart-deals.example/  a fake store
// They check: a known store gets LOW and never holds the click; an unknown shop gets a warning with
// reasons; the scam gets HIGH and holds the click until the person chooses; and no typed payment
// value ever ends up in the extension's storage, its messages, or any request.
// All data is fictional. 4111 1111 1111 1111 is a standard TEST card number.

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { launch, run } = require('./harness');

const PAGES = path.join(__dirname, '..', 'pages');
const STORES = {
  known: 'https://granmart.example/checkout-known-store.html',
  unknown: 'https://cozy-quilts.example/checkout-unknown-shop.html',
  scam: 'https://wa1mart-deals.example/checkout-scam.html',
};
const TEST_CARD = '4111 1111 1111 1111';
const TYPED = ['4111', '1111 1111', '08/29', '987', 'Jane Testperson'];

const CARD = '#email-anti-scam-warning .card';
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

async function setup(env) {
  // Serve the practice pages on the store addresses (registered after the harness's routes, so these win).
  await env.context.route(/^https:\/\/(granmart|cozy-quilts|wa1mart-deals)\.example\//, route => {
    const file = path.join(PAGES, path.normalize(new URL(route.request().url()).pathname).replace(/^\/+/, ''));
    if (!file.startsWith(PAGES) || !fs.existsSync(file)) return route.fulfill({ status: 404, body: 'not found' });
    return route.fulfill({ contentType: 'text/html', body: fs.readFileSync(file) });
  });
  // Every message any part of the extension sends to the service worker, as text.
  await env.worker.evaluate(() => {
    self.__messages = [];
    chrome.runtime.onMessage.addListener(message => { self.__messages.push(JSON.stringify(message)); });
  });
}

async function open(env, url) {
  const page = await env.context.newPage();
  await page.goto(url);
  await page.waitForTimeout(800); // the page scripts start when the page is idle
  return page;
}
const done = page => page.locator('#done').isVisible();
const cardText = page => page.locator(CARD).innerText();
// The transaction check's card (the ordinary page check can show its own card on a scam page too).
const paymentCards = page => page.locator(CARD, { hasText: 'THREAT LEVEL' }).count();
const setSettings = (env, partial) => env.worker.evaluate(async partial => {
  const { settings } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...(settings || {}), ...partial } });
}, partial);

test('known store: LOW, a small calm card, and the order goes through', async env => {
  const page = await open(env, STORES.known);
  await page.click('#place');
  await page.locator(CARD).waitFor();
  const text = await cardText(page);
  assert.ok(/THREAT LEVEL: LOW/i.test(text), text);
  assert.ok(/known store/i.test(text) && /Granmart/.test(text), text);
  assert.ok(!/\bsafe\b/i.test(text), 'never says "safe"');
  assert.ok(await page.locator(`${CARD}.corner`).count(), 'a corner card, not one covering the page');
  assert.strictEqual(await page.locator('#email-anti-scam-warning .backdrop').count(), 0, 'nothing covers the page');
  assert.ok(await done(page), 'the order went through: LOW never holds the click');
  assert.ok(!/Continue anyway/i.test(text), 'nothing to continue past');
  await page.close();
});

test('known store: entering card details shows LOW and never blocks typing', async env => {
  const page = await open(env, STORES.known);
  await page.click('#cc');
  await page.locator(CARD).waitFor();
  assert.ok(/THREAT LEVEL: LOW/i.test(await cardText(page)));
  await page.keyboard.type(TEST_CARD);
  assert.strictEqual(await page.inputValue('#cc'), TEST_CARD, 'typing was not interrupted');
  await page.close();
});

test('known store: Enter in the card box (a form submit) still goes through', async env => {
  const page = await open(env, STORES.known);
  await page.fill('#cc', TEST_CARD);
  await page.press('#cc', 'Enter');
  await page.waitForTimeout(200);
  assert.ok(await done(page));
  await page.close();
});

test('unknown shop: MEDIUM with plain reasons and advice, and the order still goes through', async env => {
  const page = await open(env, STORES.unknown);
  await page.click('#place');
  await page.locator(CARD).waitFor();
  const text = await cardText(page);
  assert.ok(/THREAT LEVEL: MEDIUM/i.test(text), text);
  assert.ok(/Why we're warning you/i.test(text), text);
  assert.ok(/cozy-quilts\.example/.test(text) && /well-known/i.test(text), text);
  assert.ok(/credit card/i.test(text) && /gift card/i.test(text), 'tells the person how to pay safely');
  assert.strictEqual(await page.locator('#email-anti-scam-warning .backdrop').count(), 0, 'MEDIUM does not cover the page');
  assert.ok(await done(page), 'MEDIUM never holds the click');
  await page.close();
});

test('scam checkout: HIGH, the click is held, reasons listed', async env => {
  const page = await open(env, STORES.scam);
  await page.click('#place');
  await page.locator(CARD).waitFor();
  const text = await cardText(page);
  assert.ok(/THREAT LEVEL: HIGH/i.test(text), text);
  assert.ok(/Walmart/.test(text), 'names the store it pretends to be');
  assert.ok(/gift cards/i.test(text), text);
  assert.ok(await page.locator('#email-anti-scam-warning .backdrop').count(), 'the card covers the page');
  await page.waitForTimeout(300);
  assert.ok(!(await done(page)), 'the purchase did NOT go through');
  assert.ok(!env.reached('collect-payments.example'), 'nothing was sent to the other website');
  await page.close();
});

test('scam checkout: "Continue anyway" lets the person go ahead, once they choose', async env => {
  const page = await open(env, STORES.scam);
  await page.click('#place');
  await page.locator(CARD).waitFor();
  await page.locator('#email-anti-scam-warning button', { hasText: 'Continue anyway' }).click();
  await page.waitForTimeout(200);
  assert.ok(await done(page), 'the person chose to continue: the purchase went ahead');
  assert.strictEqual(await paymentCards(page), 0, 'the card is gone');
  // The next payment click is a new payment moment: warned again.
  await page.click('#place');
  await page.locator(CARD).waitFor();
  assert.ok(/THREAT LEVEL: HIGH/i.test(await cardText(page)));
  await page.close();
});

test('scam checkout: "Go back to safety" leaves the page', async env => {
  const page = await env.context.newPage();
  await page.goto(`${env.secure}legit-shop.html`);
  await page.goto(STORES.scam);
  await page.waitForTimeout(800);
  await page.click('#place');
  await page.locator('#email-anti-scam-warning button.primary', { hasText: 'Go back to safety' }).click();
  await page.waitForURL(/legit-shop\.html/);
  await page.close();
});

test('scam checkout: clicking into the card box warns before any details are typed', async env => {
  const page = await open(env, STORES.scam);
  await page.click('#cc');
  await page.locator(CARD).waitFor();
  const text = await cardText(page);
  assert.ok(/THREAT LEVEL: HIGH/i.test(text), text);
  assert.ok(/Do not enter/i.test(text), text);
  assert.notStrictEqual(await page.evaluate(() => document.activeElement && document.activeElement.id), 'cc', 'the card box was left');
  await page.close();
});

test('ordinary buttons and links on a checkout do nothing', async env => {
  const page = await open(env, STORES.unknown);
  await page.evaluate(() => {
    const b = document.createElement('button');
    b.id = 'keep'; b.type = 'button'; b.textContent = 'Continue shopping';
    document.body.append(b);
  });
  await page.click('#keep');
  await page.click('h1');
  await page.waitForTimeout(300);
  assert.strictEqual(await paymentCards(page), 0);
  await page.close();
});

test('no typed payment value ever reaches storage, messages, or requests', async env => {
  const page = await open(env, STORES.scam);
  await page.click('#cc');
  await page.locator('#email-anti-scam-warning button', { hasText: 'Continue anyway' }).click();
  await page.fill('#cc', TEST_CARD);
  await page.fill('#exp', '08/29');
  await page.fill('#cvv', '987');
  await page.fill('#gift', 'Jane Testperson');
  await page.click('#place');
  await page.locator(CARD).waitFor();
  // Send a false-alarm report too: it must carry only the host, verdict, and reasons.
  await page.locator('#email-anti-scam-warning button', { hasText: 'This is a false alarm' }).click();
  await page.locator('#email-anti-scam-warning button', { hasText: 'Continue anyway' }).click();
  await page.waitForTimeout(500);

  const stored = await env.worker.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)));
  const messages = await env.worker.evaluate(() => self.__messages.join('\n'));
  assert.ok(/payment-check/.test(messages), 'the false-alarm report was sent (so this test really looked at a message)');
  for (const value of TYPED) {
    assert.ok(!stored.includes(value), `"${value}" found in extension storage`);
    assert.ok(!messages.includes(value), `"${value}" found in a message to the service worker`);
    assert.ok(!env.requests.some(u => decodeURIComponent(u).includes(value)), `"${value}" found in a request`);
  }
  // And nothing typed is in the page's own copy of the warning card.
  const card = await page.evaluate(() => document.getElementById('email-anti-scam-warning') ? document.getElementById('email-anti-scam-warning').shadowRoot.textContent : '');
  for (const value of TYPED) assert.ok(!card.includes(value), `"${value}" shown in the card`);
  await page.close();
});

test('the "Check payments" setting turns the transaction check off', async env => {
  await setSettings(env, { checkPayments: false });
  try {
    const page = await open(env, STORES.scam);
    await page.click('#place');
    await page.waitForTimeout(400);
    assert.strictEqual(await paymentCards(page), 0, 'no payment card');
    assert.ok(await done(page), 'nothing held');
    await page.close();
  } finally {
    await setSettings(env, { checkPayments: true });
  }
});

test('the settings page has the "Check payments" switch, on by default', async env => {
  const page = await env.context.newPage();
  await page.goto(`chrome-extension://${env.extensionId}/ui/options.html`);
  const box = page.locator('#checkPayments');
  assert.ok(await box.isChecked(), 'on by default');
  await box.uncheck();
  await page.waitForTimeout(300);
  const saved = await env.worker.evaluate(async () => (await chrome.storage.local.get('settings')).settings.checkPayments);
  assert.strictEqual(saved, false);
  await box.check();
  await page.close();
});

(async () => {
  const env = await launch();
  await setup(env);
  await run(tests, env);
})();

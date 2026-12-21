// Browser tests for "before you send money" (content/payment-guard.js, core/money-rules.js) and the
// "I already sent money" page (ui/money-help.html), in real Chromium with the real extension.
// Run with:  node tests/browser/money.test.js   (needs Playwright: npm install)
// Practice pages on made-up addresses only. No real bank, and no money.

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { launch, run } = require('./harness');

const PAGES = path.join(__dirname, '..', 'pages');
const BANK = 'https://first-granblock-bank.example/send-money.html';
const GIFT = 'https://granmart.example/gift-card.html';
const CARD = '#email-anti-scam-warning .card';
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

async function setup(env) {
  await env.context.route(/^https:\/\/(granmart|first-granblock-bank)\.example\//, route => {
    const file = path.join(PAGES, path.basename(new URL(route.request().url()).pathname));
    return fs.existsSync(file) ? route.fulfill({ contentType: 'text/html', body: fs.readFileSync(file) }) : route.fulfill({ status: 404, body: 'not found' });
  });
  await env.worker.evaluate(() => {
    self.__messages = [];
    chrome.runtime.onMessage.addListener(m => { self.__messages.push(JSON.stringify(m)); });
  });
}
async function open(env, url) {
  const page = await env.context.newPage();
  await page.goto(url);
  await page.waitForTimeout(800);
  return page;
}
const done = page => page.locator('#done').isVisible();
const cards = page => page.locator(CARD).count();
const text = page => page.locator(CARD).innerText();
// A moment later, as a person would: a click right after the card appears doesn't count (double-clicks).
const press = async (page, label) => { await page.locator(CARD).waitFor(); await page.waitForTimeout(800); return pressNow(page, label); };
const pressNow = (page, label) => page.locator(`${CARD} button`, { hasText: label }).click();
const setSettings = (env, partial) => env.worker.evaluate(async partial => {
  const { settings } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...(settings || {}), ...partial } });
}, partial);

test('sending money from a real bank: the click is held and ONE question is asked', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await page.locator(CARD).waitFor();
  const t = await text(page);
  assert.ok(/is someone telling you to/i.test(t) && /only met online/i.test(t), t);
  assert.ok(!/fake store|THREAT LEVEL/i.test(t), 'the bank is real: never call it a fake store');
  assert.strictEqual(await done(page), false, 'the money was sent before the person answered');
  const focused = await page.evaluate(() => document.getElementById('email-anti-scam-warning').shadowRoot.activeElement.textContent);
  assert.strictEqual(focused, 'Yes, or not sure', 'pressing Enter by accident must be the careful answer');
  await page.close();
});

test('"No, none of these": the money is sent with that one answer, and it isn\'t asked again on this page', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await press(page, 'No, none of these');
  await page.waitForTimeout(200);
  assert.ok(await done(page), 'the held click went through');
  assert.strictEqual(await cards(page), 0);
  await page.click('#send');
  await page.waitForTimeout(300);
  assert.strictEqual(await cards(page), 0, 'asked twice');
  await page.close();
});

test('"Yes, or not sure": a clear stop with what to do, and nothing is sent', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await press(page, 'Yes, or not sure');
  const t = await text(page);
  assert.ok(/Don't send this money/.test(t) && /back of your card/.test(t), t);
  assert.strictEqual(await done(page), false);
  await press(page, 'OK, I won\'t do it');
  assert.strictEqual(await cards(page), 0);
  assert.strictEqual(await done(page), false);
  assert.ok(page.url().startsWith(BANK), 'stays on the bank page');
  await page.click('#send');
  await page.locator(CARD).waitFor(); // a "yes" is never remembered as a "no"
  await page.close();
});

test('a double-click never sends money by landing on a "continue" button that just appeared', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await pressNow(page, 'No, none of these');
  await page.waitForTimeout(200);
  assert.strictEqual(await done(page), false, 'on the question');
  await page.click('#send');
  await press(page, 'Yes, or not sure');
  await pressNow(page, 'Continue anyway');
  await page.waitForTimeout(200);
  assert.strictEqual(await done(page), false, 'on the stop card');
  await page.dblclick('#send');
  await page.waitForTimeout(300);
  assert.strictEqual(await done(page), false, 'a real double-click on Send');
  await page.close();
});

test('the "No" button is on screen without scrolling on a small laptop', async env => {
  const page = await open(env, BANK);
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.click('#send');
  const box = await page.locator(`${CARD} button`, { hasText: 'No, none of these' }).boundingBox();
  assert.ok(box.y + box.height <= 720, `bottom at ${box.y + box.height}`);
  await page.close();
});

test('"I understand the risk" on the stop card is still the person\'s choice', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await press(page, 'Yes, or not sure');
  await press(page, 'Continue anyway');
  await page.waitForTimeout(200);
  assert.ok(await done(page));
  await page.close();
});

test('Escape sends nothing', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await page.locator(CARD).waitFor();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);
  assert.deepStrictEqual([await cards(page), await done(page)], [0, false]);
  await page.close();
});

test('everyday banking is never interrupted: own accounts, codes, menus, and paying a bill', async env => {
  const page = await open(env, BANK);
  for (const id of ['#own', '#code', '#nav-send']) {
    await page.click(id);
    await page.waitForTimeout(200);
    assert.strictEqual(await cards(page), 0, id);
  }
  await page.click('#bill');
  await page.locator(CARD).waitFor();
  const t = await text(page);
  assert.ok(/LOW/.test(t) && /real First Granblock Bank website/.test(t), t);
  assert.strictEqual(await page.locator('#email-anti-scam-warning .backdrop').count(), 0, 'a bill is never held');
  await page.click('#nav-page');
  await page.waitForURL(/legit-shop/);
  await page.close();
});

test('gift cards at a real, known store: asks before they go in the cart', async env => {
  const page = await open(env, GIFT);
  await page.click('#add');
  await page.locator(CARD).waitFor();
  assert.ok(/is someone telling you to buy gift cards/i.test(await text(page)));
  assert.strictEqual(await done(page), false);
  await press(page, 'Yes, or not sure');
  assert.ok(/Only scammers ask to be paid with gift cards/.test(await text(page)));
  await page.close();
});

test('privacy: the amount, the name, and the answer never reach storage, messages, or a request', async env => {
  const page = await open(env, BANK);
  await page.fill('#to', 'Zebediah Quill');
  await page.fill('#amount', '7341.19');
  await page.click('#send');
  await press(page, 'Yes, or not sure');
  await press(page, 'I already sent money');
  await page.waitForTimeout(400);
  const kept = await env.worker.evaluate(async () => JSON.stringify([await chrome.storage.local.get(null), await chrome.storage.session.get(null), self.__messages]));
  for (const secret of ['Zebediah', '7341']) {
    assert.ok(!kept.includes(secret), `${secret} was kept`);
    assert.ok(!env.requests.some(u => u.includes(secret)), `${secret} was sent`);
  }
  assert.ok(!/toldToSend|MONEY/.test(kept.replace(/OPEN_MONEY_HELP/g, '').replace(/checkMoney/g, '')), 'the answer was kept');
  for (const p of env.context.pages()) if (p.url().includes('money-help.html')) await p.close();
  await page.close();
});

test('the setting turns the question off', async env => {
  await setSettings(env, { checkMoney: false });
  const page = await open(env, BANK);
  await page.click('#send');
  await page.waitForTimeout(300);
  assert.deepStrictEqual([await cards(page), await done(page)], [0, true]);
  await setSettings(env, { checkMoney: true });
  await page.close();
});

test('"I already sent money" on the stop card opens the help page', async env => {
  const page = await open(env, BANK);
  await page.click('#send');
  await press(page, 'Yes, or not sure');
  const [help] = await Promise.all([env.context.waitForEvent('page'), press(page, 'I already sent money')]);
  await help.waitForURL(/ui\/money-help\.html$/);
  await help.click('[data-method="gift_cards"]');
  assert.ok(/Keep the cards and the receipt/.test(await help.innerText('#step-list')));
  assert.ok(/1-833-372-8311/.test(await help.innerText('#everyone')));
  await help.click('#back');
  await help.click('[data-method="wire"]');
  assert.ok(/recall it/.test(await help.innerText('#step-list')));
  await help.close();
  await page.close();
});

test('the popup and the settings page lead to the help page too', async env => {
  for (const file of ['popup', 'options']) {
    const page = await env.context.newPage();
    await page.goto(`chrome-extension://${env.extensionId}/ui/${file}.html`);
    await page.waitForTimeout(300);
    const [help] = await Promise.all([env.context.waitForEvent('page'), page.click('#money-help')]);
    await help.waitForURL(/ui\/money-help\.html$/);
    await help.close();
    await page.close();
  }
});

(async () => {
  const env = await launch();
  await setup(env);
  await run(tests, env);
})();

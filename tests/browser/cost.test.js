// Browser tests for the real cost of subscriptions and loans (content/cost-guard.js), the reminder
// (content/reminders.js), and "My subscriptions" (ui/subscriptions.html), in real Chromium.
// Run with:  node tests/browser/cost.test.js   (needs Playwright: npm install)
// Practice pages on made-up addresses only. Nothing is charged.

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { launch, run } = require('./harness');

const PAGES = path.join(__dirname, '..', 'pages');
const TRIAL = 'https://silver-puzzles.example/free-trial.html';
const LOAN = 'https://quickcash-corner.example/payday-loan.html';
const CARD = '#email-anti-scam-warning .card';
const BACKDROP = '#email-anti-scam-warning .backdrop';
const DAY = 24 * 60 * 60 * 1000;
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

async function setup(env) {
  await env.context.route(/^https:\/\/(silver-puzzles|quickcash-corner|garden-club)\.example\//, route => {
    const file = path.join(PAGES, path.basename(new URL(route.request().url()).pathname));
    return file.endsWith('.html') && fs.existsSync(file) ? route.fulfill({ contentType: 'text/html', body: fs.readFileSync(file) })
      : route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Garden club</title><h1>Tulips</h1>' });
  });
}
async function open(env, url) {
  const page = await env.context.newPage();
  await page.goto(url);
  await page.waitForTimeout(700);
  return page;
}
const done = page => page.locator('#done').isVisible();
const cards = page => page.locator(CARD).count();
const text = page => page.locator(CARD).innerText();
const press = async (page, label) => { await page.locator(CARD).waitFor(); await page.waitForTimeout(800); await page.locator(`${CARD} button`, { hasText: label }).click(); };
const stored = env => env.worker.evaluate(async () => (await chrome.storage.local.get('subscriptions')).subscriptions || []);
const store = (env, items) => env.worker.evaluate(async items => {
  await chrome.storage.local.remove('reminderShownAt');
  await chrome.storage.local.set({ subscriptions: items });
}, items);
const setSettings = (env, partial) => env.worker.evaluate(async partial => {
  const { settings } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...(settings || {}), ...partial } });
}, partial);

test('"Start my free trial": held once, with the price in the small print; "Remind me" saves it and goes on', async env => {
  await store(env, []);
  const page = await open(env, TRIAL);
  await page.click('#start');
  await page.locator(CARD).waitFor();
  const t = await text(page);
  assert.ok(/Free for 7 days, then \$39\.99 every month/.test(t) && /\$480 a year/.test(t), t);
  assert.ok(!/scam|danger|risk/i.test(t), `an honest trial is not a scam: ${t}`);
  assert.strictEqual(await done(page), false);
  await press(page, 'Remind me, and continue');
  await page.waitForTimeout(400);
  assert.ok(await done(page), 'the held click went through');
  const [item, ...rest] = await stored(env);
  assert.deepStrictEqual([item.host, item.price, item.period, item.trial, rest.length], ['silver-puzzles.example', 39.99, 'month', true, 0]);
  assert.ok(Math.abs(item.nextCharge - Date.now() - 7 * DAY) < 60000);
  await page.click('#start');
  await page.waitForTimeout(300);
  assert.strictEqual(await cards(page), 0, 'asked twice');
  await page.close();
});

test('"Continue without a reminder" goes on and saves nothing; "Go back" and Escape do neither', async env => {
  await store(env, []);
  for (const [leave, went] of [['Continue without a reminder', true], ['Go back', false], ['Escape', false]]) {
    const page = await open(env, TRIAL);
    await page.click('#start');
    if (leave === 'Escape') { await page.locator(CARD).waitFor(); await page.keyboard.press('Escape'); } else await press(page, leave);
    await page.waitForTimeout(300);
    assert.deepStrictEqual([await done(page), await cards(page), (await stored(env)).length], [went, 0, 0], leave);
    await page.close();
  }
});

test('a double-click never starts the trial by landing on the card, and other buttons are left alone', async env => {
  const page = await open(env, TRIAL);
  await page.click('#other');
  await page.waitForTimeout(200);
  assert.strictEqual(await cards(page), 0);
  await page.click('#start');
  await page.locator(`${CARD} button`, { hasText: 'Continue without' }).click();
  await page.waitForTimeout(200);
  assert.strictEqual(await done(page), false);
  await page.close();
});

test('"Place order" also buys ordinary things: held only when today\'s total is the trial price', async env => {
  for (const [query, held] of [['', false], ['?total=1', true]]) {
    const page = await open(env, TRIAL + query);
    await page.click('#order');
    await page.waitForTimeout(300);
    assert.deepStrictEqual([await page.locator(BACKDROP).count(), await done(page)], held ? [1, false] : [0, true], query);
    await page.close();
  }
});

test('with a card box, it is told early in the corner, and nothing is held', async env => {
  await store(env, []);
  const page = await open(env, `${TRIAL}?card=1`);
  await page.locator(CARD).waitFor();
  assert.ok(/then \$39\.99 every month/.test(await text(page)));
  assert.strictEqual(await page.locator(BACKDROP).count(), 0);
  await press(page, 'Remind me before it charges');
  await page.waitForTimeout(400);
  assert.ok(/We'll remind you on/.test(await text(page)));
  assert.strictEqual((await stored(env)).length, 1);
  await press(page, 'OK');
  await page.click('#start');
  await page.waitForTimeout(300);
  assert.ok(await done(page), 'already told: not held again');
  await page.close();
});

test('clicking into the card box shows the store check first; then the price card comes back', async env => {
  await store(env, []);
  for (const early of [true, false]) { // before the price card, and on top of it
    const page = await open(env, `${TRIAL}?card=1`);
    if (!early) await page.locator(CARD, { hasText: '$39.99' }).waitFor();
    await page.click('#cc');
    await page.locator(CARD, { hasText: 'Check this store' }).waitFor();
    await press(page, 'OK');
    await page.locator(CARD, { hasText: '$39.99' }).waitFor({ timeout: 5000 });
    await press(page, 'Remind me before it charges');
    await page.locator(CARD, { hasText: 'We\'ll remind you on' }).waitFor();
    await press(page, 'OK');
    await page.waitForTimeout(1500);
    assert.strictEqual(await cards(page), 0, 'answered: not shown again');
    await page.close();
  }
  assert.strictEqual((await stored(env)).length, 1);
});

test('a payday loan: borrow, pay back, and the yearly rate, in the corner', async env => {
  const page = await open(env, LOAN);
  await page.locator(CARD).waitFor();
  const t = await text(page);
  assert.ok(/Borrow \$500, pay back \$575/.test(t) && /391% a year/.test(t) && /credit union/.test(t), t);
  assert.strictEqual(await page.locator(BACKDROP).count(), 0);
  await press(page, 'OK');
  await page.waitForTimeout(1200);
  assert.strictEqual(await cards(page), 0, 'OK means OK');
  await page.click('#apply');
  await page.waitForTimeout(200);
  assert.ok(await done(page));
  await page.close();
});

test('"Apply now" pressed before the card had time to appear is held once', async env => {
  const page = await env.context.newPage();
  await page.goto(LOAN);
  await page.waitForTimeout(400);
  await page.click('#apply');
  await page.locator(BACKDROP).waitFor();
  assert.strictEqual(await done(page), false);
  await press(page, 'I\'ve read this. Continue');
  await page.waitForTimeout(200);
  assert.ok(await done(page));
  await page.close();
});

test('the setting turns the cost cards off', async env => {
  await setSettings(env, { checkCosts: false });
  const page = await open(env, TRIAL);
  await page.click('#start');
  await page.waitForTimeout(300);
  assert.deepStrictEqual([await cards(page), await done(page)], [0, true]);
  await setSettings(env, { checkCosts: true });
  await page.close();
});

test('the reminder reaches the person on any website, never names the subscription there, and opens the list', async env => {
  await store(env, [{ id: 'silver-puzzles.example', name: 'Silver Puzzles', host: 'silver-puzzles.example', price: 39.99, period: 'month', trial: true, startedAt: Date.now() - 6 * DAY, nextCharge: Date.now() + DAY }]);
  const page = await open(env, 'https://garden-club.example/');
  await page.locator(CARD).waitFor({ timeout: 6000 });
  const seen = await page.evaluate(() => document.getElementById('email-anti-scam-warning').shadowRoot.textContent);
  assert.ok(/about to charge you/.test(seen) && !/silver|39\.99/i.test(seen), seen);
  const [list] = await Promise.all([env.context.waitForEvent('page'), press(page, 'Show me')]);
  await list.waitForURL(/ui\/subscriptions\.html$/);
  await list.locator('#list li.due').waitFor();
  assert.ok(/Silver Puzzles/.test(await list.innerText('#list')) && /Trial until/.test(await list.innerText('#list')));
  await list.click('text=I want to keep it');
  await list.locator('#list li.due').waitFor({ state: 'detached' });
  await list.close();
  await page.close();
  await env.worker.evaluate(() => chrome.storage.local.remove('reminderShownAt'));
  const again = await open(env, 'https://garden-club.example/');
  await again.waitForTimeout(2800);
  assert.strictEqual(await cards(again), 0, '"keep it" means no more reminders');
  await again.close();
});

test('My subscriptions: add by hand, the yearly total, odd text stays text, remove', async env => {
  await store(env, []);
  const page = await env.context.newPage();
  await page.goto(`chrome-extension://${env.extensionId}/ui/subscriptions.html`);
  assert.ok(await page.isVisible('#empty'));
  await page.fill('#name', 'Bad price');
  await page.fill('#price', 'ten');
  await page.click('#add button');
  assert.ok(/like 14\.99/.test(await page.innerText('#add-error')));
  for (const [name, price, period] of [['Garden Club', '$119', 'year'], ['<img src=x onerror=alert(1)>', '10', 'month']]) {
    await page.fill('#name', name);
    await page.fill('#price', price);
    await page.selectOption('#period', period);
    await page.click('#add button');
    await page.locator('#list h3', { hasText: name }).waitFor();
  }
  assert.strictEqual(await page.locator('#list img').count(), 0);
  assert.ok(/\$239\.00 a year/.test(await page.innerText('#total')), await page.innerText('#total'));
  await page.locator('#list li', { hasText: 'Garden Club' }).locator('button').click();
  await page.waitForFunction(() => /\$120\.00/.test(document.getElementById('total').textContent));
  await page.close();
});

test('the popup and settings lead to the list, and settings can delete it', async env => {
  await store(env, [{ host: 'club.example', name: 'Club', price: 5, period: 'month' }]);
  for (const file of ['popup', 'options']) {
    const page = await env.context.newPage();
    await page.goto(`chrome-extension://${env.extensionId}/ui/${file}.html`);
    await page.waitForTimeout(300);
    const [list] = await Promise.all([env.context.waitForEvent('page'), page.click('#my-subscriptions')]);
    await list.waitForURL(/ui\/subscriptions\.html$/);
    await list.close();
    if (file === 'options') {
      await page.click('#clear-subscriptions');
      assert.strictEqual((await stored(env)).length, 1, 'one click must not delete it');
      await page.click('#clear-subscriptions');
      await page.waitForTimeout(200);
      assert.strictEqual((await stored(env)).length, 0);
    }
    await page.close();
  }
});

test('privacy: a card number typed on the page is never kept or sent', async env => {
  await store(env, []);
  const page = await open(env, `${TRIAL}?card=1`);
  await page.fill('#cc', '4111111111111111');
  await press(page, 'OK'); // the store check
  await press(page, 'Remind me before it charges');
  await page.waitForTimeout(300);
  const kept = await env.worker.evaluate(async () => JSON.stringify([await chrome.storage.local.get(null), await chrome.storage.session.get(null)]));
  assert.ok(/silver-puzzles/.test(kept) && !kept.includes('4111'));
  assert.ok(!env.requests.some(u => u.includes('4111')));
  await page.close();
});

(async () => {
  const env = await launch();
  await setup(env);
  await run(tests, env);
})();

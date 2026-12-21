// "Before you send money" (core/money-rules.js, checkMoneyMove in rules.js), its words
// (ui/explain.js), and the "I already sent money" page's facts (ui/money-help.js).
// Run with:  node tests/money.test.js
// Real bank names appear only as facts to recognize; no real account, no real transfer.

const assert = require('assert');
const path = require('path');
const EXT = path.join(__dirname, '..', 'extension');
const { analyze, checkMoneyMove, checkPayment, stopsPerson } = require(path.join(EXT, 'rules.js'));
const { validateInput, validateResult } = require('./contract.js');
const Explain = require(path.join(EXT, 'ui', 'explain.js'));
const MoneyHelp = require(path.join(EXT, 'ui', 'money-help.js'));
const { MONEY_SERVICES } = require(path.join(EXT, 'data', 'money-services.js'));

let passed = 0;
let total = 0;
function check(name, fn) {
  total++;
  try { fn(); passed++; console.log(`PASS  ${name}`); } catch (err) { console.log(`FAIL  ${name}: ${err.message.split('\n')[0]}`); process.exitCode = 1; }
}
const move = (pageUrl, buttonText, extra = {}) => checkMoneyMove({ pageUrl, buttonText, pageTitle: '', mainHeadings: [], ...extra });
const CHASE = 'https://secure.chase.com/web/auth/dashboard';
const SHOP = 'https://www.target.com/p/1';

// ---------- asks ----------
for (const [url, words, kind, extra] of [
  [CHASE, 'Send', 'transfer'], [CHASE, 'Send now', 'transfer'], [CHASE, 'Send with Zelle®', 'transfer'], [CHASE, 'Confirm & send', 'transfer'],
  [CHASE, 'Schedule wire transfer', 'transfer'], ['https://venmo.com/pay', 'Send $500.00', 'transfer'], ['https://www.westernunion.com/x', 'Send money', 'transfer'],
  ['https://small-town-credit-union.example/', 'Send money', 'transfer'], // a bank we don't know: clear words are enough
  ['https://www.coinbase.com/buy', 'Buy now', 'crypto'], ['https://www.coinbase.com/', 'Preview buy', 'crypto'], ['https://unknown-exchange.example/', 'Buy $5,000 of Bitcoin', 'crypto'],
  ['https://unknown-exchange.example/', 'Send crypto', 'crypto'], [CHASE, 'Send Bitcoin', 'crypto'],
  [SHOP, 'Add to cart', 'gift_cards', { pageTitle: '$500 Visa Gift Card : Target' }], [SHOP, 'Buy now', 'gift_cards', { mainHeadings: ['Apple Gift Card'] }], [SHOP, 'Buy gift cards', 'gift_cards'],
]) check(`asks: "${words}" on ${new URL(url).hostname}`, () => {
  const r = move(url, words, extra);
  assert.ok(r, 'did not ask');
  assert.strictEqual(r.kind, kind);
  assert.deepStrictEqual([r.verdict, r.recommendedAction], ['warn', 'VERIFY_INDEPENDENTLY']);
  assert.deepStrictEqual(r.reasons.map(x => x.code), ['MONEY_LEAVES_NOW']);
});

// ---------- never gets in the way ----------
for (const [url, words, extra] of [
  [CHASE, 'Transfer to my savings'], [CHASE, 'Transfer'], [CHASE, 'Make a payment'], [CHASE, 'Pay bill'], [CHASE, 'Send me a code'], [CHASE, 'Send code'],
  [CHASE, 'Send message'], [CHASE, 'Send feedback'], [CHASE, 'Sign in'], [CHASE, 'Buy now'], [CHASE, ''],
  ['https://mail.example/', 'Send'], ['https://florist.example/', 'Send flowers'], ['https://www.coinbase.com/', 'Learn about crypto'],
  [SHOP, 'Add to cart', { pageTitle: 'Electric kettle : Target' }], [SHOP, 'Apply gift card'],
  [SHOP, 'Add to cart', { pageTitle: 'Gift card holder and balance checker' }], [SHOP, 'Check out', { pageTitle: 'How to avoid gift card scams' }],
  ['https://chase.com.evil.example/', 'Send'], // not the bank: the fake-website checks handle it
]) check(`does not ask: "${words}" on ${new URL(url).hostname}${extra ? ` (${extra.pageTitle})` : ''}`, () => assert.strictEqual(move(url, words, extra), null));

// ---------- the person's answer ----------
check('"yes, or not sure" stops, whatever the kind; only exactly true counts', () => {
  for (const [url, words] of [[CHASE, 'Send'], ['https://www.coinbase.com/', 'Buy now'], [SHOP, 'Buy gift cards']]) {
    const r = move(url, words, { toldToSend: true });
    assert.ok(stopsPerson(r));
    assert.deepStrictEqual(r.reasons.map(x => x.code), ['TOLD_TO_SEND_MONEY']);
    assert.ok(!stopsPerson(move(url, words, { toldToSend: 'no' })));
  }
});
check('input and result follow the contract, and hold only the button\'s words', () => {
  const input = { source: 'payment', pageUrl: CHASE, pageTitle: 'Send money', visibleText: '', links: [], forms: [], context: { trigger: 'money_move', buttonText: 'Send', toldToSend: true } };
  assert.deepStrictEqual(validateInput(input), []);
  assert.deepStrictEqual(validateResult(analyze(input)), []);
  assert.ok(validateInput({ ...input, context: { ...input.context, amount: '500' } }).length, 'an amount must break the contract');
  assert.deepStrictEqual(analyze(input).evidence, [{ kind: 'text', value: 'send', reasonCode: 'TOLD_TO_SEND_MONEY' }]);
});
check('the engine itself takes only exactly true as a yes', () => {
  const input = { source: 'payment', pageUrl: CHASE, pageTitle: '', visibleText: '', links: [], forms: [], context: { trigger: 'money_move', buttonText: 'Send', toldToSend: 'no' } };
  assert.deepStrictEqual(analyze(input).reasons.map(r => r.code), ['MONEY_LEAVES_NOW']);
});
check('bad input never throws and never asks', () => {
  for (const bad of [undefined, null, 5, {}, { pageUrl: {}, buttonText: 5 }, { pageUrl: 'file:///x', buttonText: 'Send money' }, { pageUrl: CHASE, buttonText: 'Send', mainHeadings: 'x', pageTitle: 9 }]) {
    const r = checkMoneyMove(bad);
    assert.ok(r === null || r.kind === 'transfer');
  }
});

// ---------- a real bank is never called a fake store ----------
check('paying on a real bank\'s or money service\'s own website is LOW, named, and never held', () => {
  for (const [url, name] of [[CHASE, 'Chase'], ['https://www.coinbase.com/buy', 'Coinbase'], ['https://www.zellepay.com/', 'Zelle']]) {
    const r = checkPayment({ pageUrl: url, pageTitle: 'Send money with Zelle', visibleText: 'Pay with Zelle or wire transfer', links: [], forms: [], context: { trigger: 'button', buttonText: 'Make a payment' } });
    assert.deepStrictEqual([r.threatLevel, r.store, r.service, stopsPerson(r)], ['low', name, true, false], url);
    assert.ok(Explain.describe(r, 3, 'payment', { level: 'low', store: r.store, service: true, host: r.host }).headline.includes(name));
  }
  const fake = checkPayment({ pageUrl: 'https://chase-secure.example/pay', pageTitle: 'Chase', visibleText: 'Pay with Zelle', links: [], forms: [], context: { trigger: 'button', buttonText: 'Pay now' } });
  assert.strictEqual(fake.threatLevel, 'high', 'a fake bank is still stopped');
});
check('every money service has a name, a kind, and plain website names', () => {
  for (const s of MONEY_SERVICES) {
    assert.ok(s.label && ['bank', 'transfer', 'crypto'].includes(s.kind) && s.domains.length, s.label);
    for (const d of s.domains) assert.match(d, /^[a-z0-9-]+(\.[a-z0-9-]+)+$/);
  }
});

// ---------- the words ----------
check('the card: a question first, a clear stop after "yes", and "No" always possible', () => {
  for (const [url, words] of [[CHASE, 'Send'], ['https://www.coinbase.com/', 'Buy now'], [SHOP, 'Buy gift cards']]) {
    const first = move(url, words);
    const ask = Explain.describe(first, 3, 'money', { kind: first.kind });
    assert.match(ask.headline, /^Is someone telling you to .+\?$/);
    assert.strictEqual(ask.top.length, 4);
    assert.ok(ask.canContinue && !/\bstop\b/i.test(ask.headline));
    const stop = Explain.describe(move(url, words, { toldToSend: true }), 3, 'money', { kind: first.kind });
    assert.match(stop.headline, /^Stop\. Don't/);
    assert.match(stop.advice, /back of your card/);
  }
});

// ---------- "I already sent money" ----------
check('the help page: every way to pay has steps, and only phone numbers we checked appear', () => {
  assert.deepStrictEqual(MoneyHelp.METHODS.map(m => m.id), ['bank', 'wire', 'gift_cards', 'card', 'app', 'crypto', 'cash', 'info']);
  for (const m of MoneyHelp.METHODS) assert.ok(m.steps.length >= 2 && MoneyHelp.spoken(m).includes(m.steps[0]), m.id);
  // Adding a number here means you checked it on an official page (see the top of ui/money-help.js).
  const CHECKED = ['1-800-325-6000', '1-800-666-3947', '1-877-876-2455', '1-833-372-8311'];
  const all = JSON.stringify([MoneyHelp.METHODS, MoneyHelp.EVERYONE]);
  assert.deepStrictEqual([...new Set(all.match(/\d[\d-]{8,}\d/g))].sort(), CHECKED.slice().sort());
  for (const site of all.match(/\b[a-z0-9.]+\.(gov|com|org|net)\b/gi)) assert.match(site, /\.gov$/i, `${site} is not a government website`);
});

console.log(`\n${passed}/${total} money tests passed`);

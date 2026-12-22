// What will this really cost? (core/cost-rules.js, checkCosts in rules.js), the words on the card
// (ui/explain.js), and the person's list with its reminders (subscriptions.js).
// Run with:  node tests/cost.test.js      All companies and prices are made up.
// A wrong number is worse than none: every "says nothing" example matters as much as the others.

const assert = require('assert');
const path = require('path');
const EXT = path.join(__dirname, '..', 'extension');
const { checkCosts, checkWebpage } = require(path.join(EXT, 'rules.js'));
const { solveApr } = require(path.join(EXT, 'core', 'cost-rules.js'));
const Explain = require(path.join(EXT, 'ui', 'explain.js'));
const Subs = require(path.join(EXT, 'subscriptions.js'));

let passed = 0;
let total = 0;
function check(name, fn) {
  total++;
  try { fn(); passed++; console.log(`PASS  ${name}`); } catch (err) { console.log(`FAIL  ${name}: ${err.message.split('\n').slice(0, 6).join(' ')}`); process.exitCode = 1; }
}
const costs = (text, title = '') => checkCosts({ source: 'webpage', pageUrl: 'https://shop.example/', pageTitle: title, visibleText: text, links: [], forms: [], context: {} });
const sub = text => costs(text).subscription;
const loan = text => costs(text).loan;

// ---------- subscriptions ----------
for (const [text, trialDays, introPrice, price, period, perYear] of [
  ['After your 7-day free trial, your subscription renews automatically at $39.99/month until you cancel.', 7, 0, 39.99, 'month', 479.88],
  ['Try free for 30 days, then $14.99 per month. Cancel anytime.', 30, 0, 14.99, 'month', 179.88],
  ['First month free, then $119 billed annually. Membership renews automatically.', 30, 0, 119, 'year', 119],
  ['$1 for 14 days, then $49.95 every 4 weeks. Subscription auto-renews.', 14, 1, 49.95, '4 weeks', 649.35],
  ['$4.99/month for the first 3 months, then $19.99/month. Cancel anytime.', 90, 4.99, 19.99, 'month', 239.88],
  ['Your plan renews at $4.99/month for the first 3 months, then at $19.99/month.', 90, 4.99, 19.99, 'month', 239.88],
  ['3-day trial. $0 due today. You will be charged $29.99 weekly until you cancel your subscription.', 3, 0, 29.99, 'week', 1559.48],
  ['Basic $9.99/month. Pro $19.99/month. Start your free trial of Pro. After the trial it renews at $19.99/month.', null, 0, 19.99, 'month', 239.88],
]) check(`subscription: ${text.slice(0, 60)}`, () => {
  const s = sub(text);
  assert.ok(s, 'found nothing');
  assert.deepStrictEqual([s.trial, s.trialDays, s.introPrice, s.price, s.period, s.perYear], [true, trialDays, introPrice, price, period, perYear]);
});
check('an ordinary subscription is one too, without a trial', () => assert.deepStrictEqual(sub('Membership $15.99/month. Cancel anytime.'), { trial: false, trialDays: null, introPrice: null, price: 15.99, period: 'month', perYear: 191.88, dueToday: null }));
check('several prices and no way to tell which: it says the price isn\'t clear, never a guess', () => {
  const s = sub('Free trial. Your plan automatically renews. Basic $9.99/month Pro $19.99/month.');
  assert.deepStrictEqual([s.trial, s.price, s.perYear], [true, null, null]);
});
for (const text of ['Lifetime access. One-time payment of $49. No subscription.', 'This gift membership is $60 a year and does not renew.', 'Apartment for rent: $1,200/month.', 'Earn $18 a week walking dogs.',
  'Subscribe to our newsletter for recipes.', 'Your membership card costs $5.', 'Order total $37.45. Place order.', 'Free trial lesson on Saturday. Bring water.', 'Subscribe: Basic $9.99/month, Pro $19.99/month.', '']) {
  check(`no subscription: "${text}"`, () => assert.strictEqual(sub(text), null));
}

check('a store\'s own trial advertised beside your cart is not what you are buying', () => {
  const ad = 'Try Plus free for 30 days, then $14.99/month. Cancel anytime.';
  assert.strictEqual(sub(`Wool socks. Items: $32.00. Order total: $37.45. Place your order. ${ad}`), null);
  assert.strictEqual(sub(`${ad} Total due today: $0.00`).dueToday, 0);
  assert.strictEqual(sub('Annual membership $119/year. Cancel anytime. Total: $128.52').price, 119, 'sales tax is not something else');
  const trap = sub('Free trial bottle! After your 14-day trial, renews at $89.99 monthly. Order total: $4.95 shipping.');
  assert.deepStrictEqual([trap.trialDays, trap.price, trap.dueToday], [14, 89.99, 4.95], '"just pay shipping" is still told');
});

// ---------- loans ----------
for (const [text, borrow, repay, extra, apr, stated] of [
  ['Payday loan. Borrow $500, pay back $575 in 14 days.', 500, 575, 75, 391, false],
  ['Cash advance: $15 per $100 borrowed, due on your next payday.', 100, 115, 15, 391, false], // the FTC's and CFPB's own example
  ['Loan amount: $1,500. 36 monthly payments of $60.00.', 1500, 2160, 660, 25, false],
  ['Personal loan 9.99% APR. Loan amount $5,000, 60 monthly payments of $106.21.', 5000, 6372.6, 1372.6, 9.99, true],
  ['Lease-to-own this TV. Cash price $599. Only $19.99 a week for 78 weeks.', 599, 1559.22, 960.22, 157, false],
  ['Payday loan. Loan amount $300. Term 14 days. Loan fee $45. Late fee $30.', 300, 345, 45, 391, false],
  ['Payday loan, APR 662%.', null, null, null, 662, true],
]) check(`loan: ${text.slice(0, 60)}`, () => {
  const l = loan(text);
  assert.ok(l, 'found nothing');
  assert.deepStrictEqual([l.borrow, l.repay, l.extra, l.apr, l.aprStated], [borrow, repay, extra, apr, stated]);
});
check('a late fee is never counted as the cost of the loan', () => assert.strictEqual(loan('Payday loan. Loan amount $300. Term 14 days. Late fee $30.'), null));
check('pay in 4 with no interest: the total, and no extra cost', () => {
  const l = loan('4 interest-free payments of $25.00 with Klarna every 2 weeks.');
  assert.deepStrictEqual([l.kind, l.payments, l.payment, l.repay, l.apr, l.extra], ['pay_later', 4, 25, 100, 0, null]);
});
check('the yearly rate is right: the standard loan formula, both ways', () => {
  for (const [rate, n, borrow] of [[9.99, 60, 5000], [24, 36, 1500], [180, 12, 800]]) {
    const r = rate / 1200;
    const pay = borrow * r / (1 - Math.pow(1 + r, -n));
    assert.ok(Math.abs(solveApr(borrow, pay, n, 365 / 12) - rate) < 0.01, `${rate}%`);
  }
  assert.strictEqual(solveApr(100, 25, 4, 14), 0);
});
for (const text of ['Personal loan rates from 6.99% - 35.99% APR.', 'What is a payday loan? A typical fee is $15 per $100. Consumer Financial Protection Bureau.', 'Title loan. Get your cash today!',
  'You can borrow up to 5 library books.', 'Order total $37.45. Place order.', 'Savings account. Earn 4.2% APR.', 'Payday loan. Borrow $500, pay back $90,000.', '']) {
  check(`no loan cost: "${text.slice(0, 60)}"`, () => assert.strictEqual(loan(text), null));
}

// ---------- never a scam warning ----------
check('an honest trial page and a loan page are not scam warnings', () => {
  for (const text of ['After your 7-day free trial, your subscription renews at $39.99/month.', 'Loan amount: $1,500. 36 monthly payments of $60.00.']) {
    assert.strictEqual(checkWebpage({ source: 'webpage', pageUrl: 'https://shop.example/', pageTitle: '', visibleText: text, links: [], forms: [], context: {} }).verdict, 'no_warning_signs');
  }
});
check('bad input gives nothing, never an error', () => {
  for (const bad of [null, undefined, 5, {}, { visibleText: 7 }, { visibleText: '$'.repeat(100000) }]) assert.deepStrictEqual(checkCosts(bad), { subscription: null, loan: null });
});
check('fast on a hostile page', () => {
  const start = Date.now();
  for (const t of ['$1 a month then free trial ', '4 payments of $25 borrow $5 ', 'free for ', '$1,111,111', 'fee fee of ']) costs(t.repeat(9000));
  assert.ok(Date.now() - start < 1000, `${Date.now() - start} ms`);
});

// ---------- the words ----------
const JAN_1 = new Date(2027, 0, 1, 12).getTime();
const words = m => JSON.stringify(m);
check('the trial card: what it becomes, the yearly cost, and the date to cancel by', () => {
  const m = Explain.describeCost('subscription', sub('After your 7-day free trial, your subscription renews at $39.99/month.'), JAN_1);
  assert.strictEqual(m.headline, 'Free for 7 days, then $39.99 every month');
  assert.ok(/about \$480 a year/.test(words(m)) && /cancel before Friday, January 8/.test(words(m)), words(m));
});
check('the loan card: what comes back, and the yearly rate', () => {
  const m = Explain.describeCost('loan', loan('Payday loan. Borrow $500, pay back $575 in 14 days.'), JAN_1);
  assert.strictEqual(m.headline, 'Borrow $500, pay back $575');
  assert.ok(/\$75 for 14 days/.test(words(m)) && /about 391% a year/.test(words(m)) && /credit union/.test(m.advice), words(m));
  assert.ok(!/about 662/.test(words(Explain.describeCost('loan', loan('Payday loan, APR 662%.'), JAN_1))), 'a rate the page states is not "about"');
});
check('facts, not fear: no cost card says scam, danger, fake, safe, or stop', () => {
  const all = [sub('Free trial. Your plan automatically renews. A $9.99/month B $19.99/month.'), sub('Membership $15.99/month. Cancel anytime.')].map(s => Explain.describeCost('subscription', s, JAN_1))
    .concat([loan('Payday loan, APR 662%.'), loan('4 interest-free payments of $25.00 with Klarna every 2 weeks.')].map(l => Explain.describeCost('loan', l, JAN_1)), [Explain.describeSaved(null), Explain.describeSaved({ remindOn: JAN_1 }), Explain.describeReminder()]);
  for (const m of all) { assert.ok(!/\b(scam|danger|fake|safe|stop)\b/i.test(words(m)), words(m)); assert.ok(!/null|undefined|NaN/.test(m.headline + m.top.map(t => t.explanation)), words(m)); }
});
check('green only when borrowing costs nothing extra; the reminder names no company', () => {
  const color = t => Explain.describeCost('loan', loan(t), JAN_1).severity;
  assert.deepStrictEqual([color('4 interest-free payments of $25.00 with Klarna every 2 weeks.'), color('Loan amount: $1,500. 36 monthly payments of $60.00.')], ['low', 'medium']);
  assert.ok(!/\$|\.com|\.example/.test(words(Explain.describeReminder())));
});

// ---------- the list and its reminders ----------
const D = Subs.DAY;
const trial = (days, extra = {}) => Subs.add([], { host: 'puzzles.example', price: 39.99, period: 'month', trial: true, nextCharge: JAN_1 + days * D, ...extra }, JAN_1);
check('reminds two days before (one for a short trial), until the charge, and not after "keep it"', () => {
  const list = trial(7);
  assert.deepStrictEqual([4.9, 5, 6.9, 7, 8, 36].map(d => Subs.due(list, JAN_1 + d * D).length), [0, 1, 1, 0, 0, 0]);
  assert.deepStrictEqual([1.9, 2, 2.9].map(d => Subs.due(trial(3), JAN_1 + d * D).length), [0, 1, 1]);
  assert.strictEqual(Subs.due(Subs.markSeen(list, 'puzzles.example', JAN_1 + 5 * D), JAN_1 + 6 * D).length, 0);
});
check('a yearly one is remembered every year; a monthly one never nags', () => {
  const yearly = Subs.add([], { host: 'club.example', price: 119, period: 'year', nextCharge: JAN_1 + 10 * D }, JAN_1);
  assert.strictEqual(Subs.due(yearly, JAN_1 + 9 * D).length, 1);
  const nextYear = Subs.nextCharge(yearly[0], JAN_1 + 20 * D);
  assert.strictEqual(new Date(nextYear).getFullYear(), 2028);
  const seen = Subs.markSeen(yearly, 'club.example', JAN_1 + 9 * D);
  assert.deepStrictEqual([Subs.due(seen, JAN_1 + 9.5 * D).length, Subs.due(seen, nextYear - D).length], [0, 1], '"keep it" lasts for one renewal only');
  assert.strictEqual(Subs.due(Subs.add([], { host: 'm.example', price: 5, period: 'month', nextCharge: JAN_1 + D }, JAN_1), JAN_1 + D / 2).length, 0);
});
check('months end where they should: January 31 plus a month is February 28', () => {
  assert.strictEqual(new Date(Subs.addPeriod(new Date(2027, 0, 31, 12).getTime(), 'month')).toDateString(), 'Sun Feb 28 2027');
  assert.strictEqual(new Date(Subs.addPeriod(new Date(2028, 1, 29, 12).getTime(), 'year')).toDateString(), 'Wed Feb 28 2029');
});
check('the yearly total, one entry per website, and only clean values are kept', () => {
  let list = trial(7);
  list = Subs.add(list, { host: 'club.example', price: 119, period: 'year' }, JAN_1);
  assert.strictEqual(Subs.total(list), 598.88);
  assert.strictEqual(Subs.add(list, { host: 'club.example', price: 99, period: 'year' }, JAN_1).length, 2);
  assert.strictEqual(Subs.total(Subs.remove(list, 'puzzles.example')), 119);
  const odd = Subs.normalize([null, 5, {}, { host: 'a.example', price: -1, period: '__proto__', nextCharge: Infinity, card: '4111 1111 1111 1111' }, { host: '<b>', name: '' }]);
  assert.deepStrictEqual(odd, [{ id: 'a.example', name: 'a.example', host: 'a.example', price: null, period: null, trial: false, startedAt: null, nextCharge: null, seenFor: null }]);
  assert.deepStrictEqual(Subs.normalize('junk'), []);
});

console.log(`\n${passed}/${total} cost tests passed`);

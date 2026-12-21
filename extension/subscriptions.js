// subscriptions.js: the person's own list of subscriptions, and when to remind them.
//
// Something is on the list only because the person pressed "Remind me" or added it themselves.
// Saved in chrome.storage.local, on this computer only, and never sent anywhere:
//   name, website, price, how often, and the date of the next charge. Nothing else.
// Removing one deletes it.
//
// The functions are plain (a list and a time in, an answer out) so tests can run them. The service
// worker and ui/subscriptions.js do the saving.

const Subscriptions = (() => {
  'use strict';

  const DAY = 24 * 60 * 60 * 1000;
  const MAX = 100;
  const PER_YEAR = { week: 52, '4 weeks': 13, month: 12, '3 months': 4, '6 months': 2, year: 1 };
  const STEP = { week: [7, 0], '4 weeks': [28, 0], month: [0, 1], '3 months': [0, 3], '6 months': [0, 6], year: [0, 12] };

  // One period later. January 31 plus a month is the last day of February, not March 3.
  function addPeriod(time, period) {
    const [days, months] = STEP[period];
    if (days) return time + days * DAY;
    const from = new Date(time);
    const to = new Date(from);
    to.setDate(1);
    to.setMonth(to.getMonth() + months);
    to.setDate(Math.min(from.getDate(), new Date(to.getFullYear(), to.getMonth() + 1, 0).getDate()));
    return to.getTime();
  }

  const text = (value, max) => (typeof value === 'string' ? value.replace(/\s+/g, ' ').trim().slice(0, max) : '');
  const when = value => (Number.isFinite(value) && value > 0 && value < 8e15 ? value : null);

  // A clean entry, or null if it isn't one. Anything unexpected is dropped, never kept.
  function normalizeItem(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const host = /^[a-z0-9.-]{1,253}$/.test(raw.host || '') ? raw.host : '';
    const name = text(raw.name, 60) || host;
    if (!name) return null;
    const price = Number.isFinite(raw.price) && raw.price > 0 && raw.price < 100000 ? Math.round(raw.price * 100) / 100 : null;
    return {
      id: text(raw.id, 60) || `${host || name}`,
      name, host, price,
      period: Object.prototype.hasOwnProperty.call(PER_YEAR, raw.period) ? raw.period : null,
      trial: raw.trial === true,
      startedAt: when(raw.startedAt),
      nextCharge: when(raw.nextCharge),
      seenFor: when(raw.seenFor),
    };
  }
  function normalize(list) {
    const items = [];
    for (const raw of Array.isArray(list) ? list : []) {
      const item = normalizeItem(raw);
      if (item && !items.some(i => i.id === item.id) && items.length < MAX) items.push(item);
    }
    return items;
  }

  // Adds one, or updates the one already there for the same website.
  function add(list, raw, now) {
    const item = normalizeItem({ ...raw, startedAt: now });
    if (!item) return normalize(list);
    const items = normalize(list).filter(i => i.id !== item.id);
    return [item, ...items].slice(0, MAX);
  }

  // The next time it charges, moved forward from the saved date. null if we don't know.
  function nextCharge(item, now) {
    if (item.nextCharge === null) return null;
    let time = item.nextCharge;
    if (!item.period) return time;
    for (let i = 0; time <= now && i < 2000; i++) time = addPeriod(time, item.period);
    return time;
  }

  // Is the free or cheap time still running?
  const inTrial = (item, now) => item.trial && item.nextCharge !== null && now < item.nextCharge;

  // Two days' notice; one for a trial of three days or less.
  function remindAt(charge, item) {
    const short = item.trial && item.startedAt !== null && charge - item.startedAt <= 3 * DAY + 60000;
    return charge - (short ? 1 : 2) * DAY;
  }

  // Which ones need a reminder now: a trial about to start charging, or a renewal that comes only
  // once or twice a year (easy to forget). Never every month: that would teach people to ignore it.
  function due(list, now) {
    return normalize(list).filter(item => {
      const firstCharge = item.trial && item.nextCharge !== null && now < item.nextCharge;
      const charge = firstCharge ? item.nextCharge : nextCharge(item, now);
      if (charge === null || item.seenFor === charge) return false;
      if (!firstCharge && item.period !== 'year' && item.period !== '6 months') return false;
      return now >= remindAt(charge, item) && now < charge;
    });
  }
  const markSeen = (list, id, now) => normalize(list).map(i => (i.id === id ? { ...i, seenFor: inTrial(i, now) ? i.nextCharge : nextCharge(i, now) } : i));
  const remove = (list, id) => normalize(list).filter(i => i.id !== id);

  const perYear = item => (item.price !== null && item.period ? Math.round(item.price * PER_YEAR[item.period] * 100) / 100 : null);
  const total = list => Math.round(normalize(list).reduce((sum, i) => sum + (perYear(i) || 0), 0) * 100) / 100;

  return { DAY, PER_YEAR, addPeriod, normalize, normalizeItem, add, remove, nextCharge, inTrial, remindAt, due, markSeen, perYear, total };
})();

// Lets tests and the service worker's tests load this file with Node. Chrome ignores this.
if (typeof module !== 'undefined') module.exports = Subscriptions;

// subscriptions-page.js: the person's list: what each one costs a year, which is about to charge,
// and adding or removing one. Everything stays in chrome.storage.local (subscriptions.js).

(async () => {
  'use strict';
  await Settings.ready;
  const $ = id => document.getElementById(id);
  const make = (tag, text, props = {}) => Object.assign(document.createElement(tag), { textContent: text, ...props });
  const usd = n => n.toLocaleString('en-US', { style: 'currency', currency: 'USD' });
  const day = time => new Date(time).toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });

  const applySize = () => { document.documentElement.style.fontSize = `${Settings.TEXT_PX[Settings.current.textSize]}px`; };
  applySize();
  Settings.onChange(applySize);

  const load = async () => Subscriptions.normalize((await chrome.storage.local.get('subscriptions')).subscriptions);
  const save = list => chrome.storage.local.set({ subscriptions: list });
  const say = text => { $('saved').textContent = text; };

  function entry(item, isDue, now) {
    const li = make('li', '', { className: isDue ? 'due' : '' });
    if (isDue) li.append(make('p', '⏰ About to charge you', { className: 'due-label' }));
    li.append(make('h3', item.name));
    const price = item.price !== null && item.period ? `${usd(item.price)} every ${item.period}` : 'Price not known';
    const next = Subscriptions.nextCharge(item, now);
    const lines = [Subscriptions.inTrial(item, now)
      ? `Trial until ${day(item.nextCharge)}. After that: ${price}.`
      : `${price}.${next !== null ? ` Next charge: ${day(next)}.` : ''}`];
    const year = Subscriptions.perYear(item);
    if (year !== null && item.period !== 'year') lines.push(`About ${usd(year)} a year.`);
    for (const line of lines) li.append(make('p', line));
    if (item.host) {
      const open = make('button', 'Go to the website to cancel', { type: 'button' });
      open.addEventListener('click', () => chrome.tabs.create({ url: `https://${item.host}/` }));
      li.append(open);
    }
    if (isDue) {
      const keep = make('button', 'I want to keep it', { type: 'button' });
      keep.addEventListener('click', async () => { await save(Subscriptions.markSeen(await load(), item.id, Date.now())); say(`OK. We won't remind you about ${item.name} again this time.`); });
      li.append(keep);
    }
    const gone = make('button', 'I cancelled it. Remove', { type: 'button' });
    gone.setAttribute('aria-label', `I cancelled ${item.name}. Remove it from the list`);
    gone.addEventListener('click', async () => { await save(Subscriptions.remove(await load(), item.id)); say(year !== null ? `Removed. That is ${usd(year)} a year you no longer pay.` : 'Removed.'); });
    li.append(gone);
    return li;
  }

  async function render() {
    const list = await load();
    const now = Date.now();
    const due = new Set(Subscriptions.due(list, now).map(i => i.id));
    const total = Subscriptions.total(list);
    $('total').textContent = list.length ? (total ? `You pay about ${usd(total)} a year.` : 'We don\'t know what these cost yet.') : '';
    $('empty').hidden = list.length > 0;
    $('list').replaceChildren(...[...list].sort((a, b) => due.has(b.id) - due.has(a.id)).map(i => entry(i, due.has(i.id), now)));
  }

  $('add').addEventListener('submit', async event => {
    event.preventDefault();
    const price = Number($('price').value.replace(/[$,\s]/g, ''));
    if (!$('name').value.trim() || !(price > 0)) { $('add-error').textContent = 'Please write a name, and a price like 14.99.'; return; }
    $('add-error').textContent = '';
    const [y, m, d] = $('date').value.split('-').map(Number);
    const name = $('name').value.trim();
    await save(Subscriptions.add(await load(), { id: `own:${name.toLowerCase()}`, name, price, period: $('period').value, trial: false, nextCharge: y ? new Date(y, m - 1, d, 12).getTime() : null }, Date.now()));
    $('add').reset();
    say(`Added ${name}.`);
  });

  chrome.storage.onChanged.addListener((changes, area) => { if (area === 'local' && changes.subscriptions) render(); });
  render();
})();

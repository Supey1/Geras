// money-help.js: "I already sent money": what to do, by how the person paid.
//
// Every phone number, website, and "ask them to reverse it" step was checked against official pages
// in December 2026. Check them again before each release, and never add a number that isn't on an
// official page: a wrong number here could send someone straight to another scammer. (Common-sense
// steps that no page states word for word: not opening the door to a courier, calling the police,
// unplugging the internet, not searching for an app's phone number.)
//   https://consumer.ftc.gov/articles/what-do-if-you-were-scammed         (steps by payment method)
//   https://ovc.ojp.gov/program/elder-fraud-abuse/national-elder-fraud-hotline   (the hotline)
//   https://www.ic3.gov                                                   (wire transfers, reporting)
// It saves and sends nothing, including which choice was pressed.

const MoneyHelp = (() => {
  'use strict';

  const YOUR_BANK = 'Use the phone number on the back of your card or on your statement, not one the caller gave you.';

  const METHODS = [
    { id: 'bank', button: '🏦 Zelle, or a transfer from my bank', title: 'You sent a bank transfer or used Zelle', steps: [
      `Call your bank or credit union right now. ${YOUR_BANK}`,
      'Say: "I was scammed. Please reverse this payment."',
      'If the bank won\'t help, you can complain to the Consumer Financial Protection Bureau at consumerfinance.gov/complaint.',
    ] },
    { id: 'wire', button: '💸 A wire transfer, Western Union, or MoneyGram', title: 'You sent a wire transfer', steps: [
      `If you used your bank: call it right now. ${YOUR_BANK} Say: "This wire was fraud. Please recall it."`,
      'If you used Western Union: call 1-800-325-6000. If you used MoneyGram: call 1-800-666-3947. Say it was fraud and ask them to reverse it.',
      'Report it at ic3.gov with the bank details you sent the money to. The FBI can sometimes ask the other bank to freeze it.',
    ] },
    { id: 'gift_cards', button: '🎁 Gift cards', title: 'You bought gift cards', steps: [
      'Keep the cards and the receipt. Don\'t throw them away.',
      'Call the company on the back of the card right now. Say the card was used in a scam, and ask for your money back.',
      'Tell the store where you bought the cards, too.',
    ] },
    { id: 'card', button: '💳 A credit or debit card', title: 'You paid with a credit or debit card', steps: [
      `Call your card company or bank. ${YOUR_BANK}`,
      'Say the charge was fraud. Ask them to reverse it and to send you a new card.',
      'Check your statement for other charges you don\'t recognize.',
    ] },
    { id: 'app', button: '📱 Venmo, Cash App, or PayPal', title: 'You used a payment app', steps: [
      'Open the app itself and report the payment as fraud. Ask them to reverse it. Don\'t search the internet for the app\'s phone number: scammers post fake ones.',
      `If the app is connected to a card or bank account, call that bank too. ${YOUR_BANK}`,
    ] },
    { id: 'crypto', button: '🪙 Bitcoin or other crypto', title: 'You sent crypto or used a Bitcoin machine', steps: [
      'Contact the company you used (like Coinbase, or the name on the Bitcoin machine). Say it was fraud and ask them to reverse it.',
      'Crypto usually can\'t be taken back, but report it anyway at ic3.gov. Some states have laws that may help.',
      'Keep the receipt, and any address or QR code they gave you.',
    ] },
    { id: 'cash', button: '💵 Cash or gold', title: 'You gave someone cash or gold', steps: [
      'If someone is coming to your home, don\'t open the door. Call 911.',
      'If they already took it, call your local police. Tell them what the person and the car looked like.',
      'If you mailed it, call the U.S. Postal Inspection Service right away at 1-877-876-2455 and ask how to stop the package. If you used FedEx, UPS, or another company, call that company.',
    ] },
    { id: 'info', button: '🔑 My password, Social Security number, or control of my computer', title: 'You gave them information or let them into your computer', steps: [
      'If they are on your computer now, turn it off or unplug the internet.',
      `Call your bank and tell them. ${YOUR_BANK}`,
      'Run a virus scan before you use the computer again.',
      'From a different device, change the password they have, and anywhere else you use the same one.',
      'If you gave your Social Security number, go to IdentityTheft.gov for the steps to protect it.',
    ] },
  ];

  const EVERYONE = [
    'Stop talking to them. Hang up, and don\'t answer when they call back.',
    'Call the National Elder Fraud Hotline: 1-833-372-8311. It\'s free help from the U.S. Department of Justice, Monday to Friday, 10 a.m. to 6 p.m. Eastern time.',
    'Report it at ReportFraud.ftc.gov and ic3.gov. A family member can help you do it.',
    'Tell someone you trust today.',
  ];

  const spoken = method => [method.title + '.', ...method.steps.map((s, i) => `Step ${i + 1}. ${s}`)].join(' ');

  return { METHODS, EVERYONE, spoken };
})();

if (typeof document !== 'undefined') (async () => {
  'use strict';
  await Settings.ready;
  const $ = id => document.getElementById(id);
  const make = (tag, text) => Object.assign(document.createElement(tag), { textContent: text });
  const applySize = () => { document.documentElement.style.fontSize = `${Settings.TEXT_PX[Settings.current.textSize]}px`; };
  applySize();
  Settings.onChange(applySize);

  let current = null;
  let reading = false;
  const resetRead = () => { reading = false; $('read').textContent = '🔊 Read to me'; };

  function show(method) {
    GranblockSpeech.stop();
    current = method;
    $('steps').hidden = !method;
    $('choices').parentElement.hidden = !!method;
    if (!method) return;
    $('h-steps').textContent = method.title;
    $('step-list').replaceChildren(...method.steps.map(s => make('li', s)));
    $('h-steps').focus();
  }

  for (const method of MoneyHelp.METHODS) {
    const button = make('button', method.button);
    button.dataset.method = method.id;
    button.addEventListener('click', () => show(method));
    $('choices').append(button);
  }
  $('everyone').replaceChildren(...MoneyHelp.EVERYONE.map(s => make('li', s)));
  $('back').addEventListener('click', () => { show(null); $('choices').querySelector('button').focus(); });
  $('print').addEventListener('click', () => window.print());
  $('read').addEventListener('click', () => {
    if (reading) { GranblockSpeech.stop(); return; }
    reading = true;
    $('read').textContent = '⏹ Stop reading';
    GranblockSpeech.speak(MoneyHelp.spoken(current), {
      rate: Settings.SPEECH_RATE[Settings.current.speechSpeed],
      onEnd: ok => { if (ok) resetRead(); else { reading = false; $('read').textContent = '🔇 Couldn\'t read aloud. The steps are written on screen.'; setTimeout(resetRead, 5000); } },
    });
  });
})();

// Lets tests load this file with Node. Chrome ignores this.
if (typeof module !== 'undefined') module.exports = MoneyHelp;

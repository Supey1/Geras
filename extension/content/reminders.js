// reminders.js: "a subscription is about to charge you". Runs in the main page of ordinary websites
// and in Gmail, so the reminder reaches the person wherever they are browsing.
//
// The card says only THAT there is a reminder. The website under it could read our card, so the
// name and price are never put on it: "Show me" opens the extension's own page.
// The service worker decides whether one is due, and answers yes at most once every few hours.

(() => {
  'use strict';
  async function look() {
    if (!Settings.current.enabled || EmailAntiScamPanel.showing()) return;
    let answer = null;
    try { answer = await chrome.runtime.sendMessage({ type: 'REMINDER_DUE' }); } catch (e) { return; }
    if (!answer || !answer.due || EmailAntiScamPanel.showing()) return;
    EmailAntiScamPanel.showWarning({
      model: Explain.describeReminder(), kind: 'cost', modal: false, primaryLabel: 'Show me',
      onBack: () => { chrome.runtime.sendMessage({ type: 'OPEN_SUBSCRIPTIONS' }).catch(() => {}); },
    });
  }
  Settings.ready.then(() => setTimeout(look, 2500)); // after the scam checks: a warning comes first
})();

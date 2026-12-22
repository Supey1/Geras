# Testing

How the extension is tested, what each measure means, and what the tests deliberately do **not** claim.

## Run everything

```
npm install            # only needed for the browser tests (Playwright)
npm test               # every test below, one summary  (npm run test:fast skips the browser tests)
npm run metrics        # re-measure accuracy and write docs/test-results.md
```
Without `npm`, run any file directly, for example `node tests/metrics.js`. If Playwright cannot find Chromium, set `CHROMIUM_PATH`. To run one browser test: `TEST_FILTER="part of the name" node tests/browser/systematic.test.js`.

## What is tested

| Layer | Files | What it checks |
|---|---|---|
| Scam checks | `tests/rules.test.js`, `regression.test.js`, `robustness.test.js`, `screens.test.js`, `service-worker.test.js`, `contract.test.js` | Every rule, realistic scam and legitimate examples, hostile input, what each screen gets (pages with ads, clicks, emails), blocking rules and service worker messages |
| Words in the interface | `tests/explain.test.js` | The same result reads the same way for every adapter |
| Settings and usability scoring | `tests/settings.test.js`, `usability-score.test.js` | Settings logic, popup status words, the scoring script |
| Accuracy | `tests/metrics.js` on `tests/corpus/cases.js` | The metrics below, with floors that catch regressions |
| Real browser, one feature each | `tests/browser/blocking`, `scanner`, `click-guard`, `ads`, `gmail-adapter`, `settings` | The real extension loaded into Chromium (`blocking`: known dangerous websites, a fresh install without website access, a browser restart) |
| Real browser, systematic | `tests/browser/systematic.test.js` | One group per practice page, plus frames, new tabs, keyboard, dynamic content, limits |
| Click protection metric | `tests/browser/click-matrix.test.js` | Every risky-click scenario: was navigation really stopped? |
| Before you send money | `tests/money.test.js`, `tests/browser/money.test.js` | Node: which buttons ask and which never do, the answer, a real bank is never called a fake store, the help page's phone numbers and websites. Browser: the click is held, "No" / "Yes" / Escape / a double-click, everyday banking isn't interrupted, gift cards at a known store, the "No" button fits a small screen, and the amount, name, and answer never reach storage, messages, or a request. Practice pages: `send-money.html` on `http://first-granblock-bank.localhost:8000/`, `gift-card.html` on `http://granmart.localhost:8000/`. |
| What it really costs | `tests/cost.test.js`, `tests/browser/cost.test.js` | Node: prices, trial lengths, and yearly rates read from a page, and the many pages where it must say nothing; the words never say "scam"; reminder dates. Browser: the trial click is held once, "Remind me" / continue / go back / Escape / a double-click, the card comes back after the store check, the reminder names nothing, the list page, and that a typed card number is never kept. |
| Transaction check | `tests/payment.test.js`, `tests/browser/payment.test.js` | Node: every threat level, every scam sign on its own and soft signs together, the three demo checkouts, the known-dangerous list, malformed input, and that a typed value can never appear in a result. Browser: a known store gets LOW and never holds the click; an unknown shop gets MEDIUM with reasons; the scam checkout gets HIGH and holds the click until "Go back to safety" or "Continue anyway"; clicking into a card box; ordinary buttons do nothing; the "Check payments" setting; and a test card number typed into every box never reaches the extension's storage, its messages (including a false-alarm report), or any request. |
| Performance | `tests/browser/performance.test.js` | Time and main-thread blocking on a huge, constantly changing page |

## Practice pages (`tests/pages/`, and `tests/fake-gmail.html`)

All addresses are made-up `.example` names; the browser tests answer them locally, so nothing touches the internet. Never replace them with real scam links.

| Page | What it tests |
|---|---|
| `fake-gmail.html` | Gmail extraction and the email panel (served as `https://mail.google.com/` in the tests) |
| `fake-webpage.html` | Generic extraction (hidden and typed text skipped), a mismatched link, a password form to another site |
| `fake-ad.html` | Promotional text and suspicious destinations; an ad inserted later; an ordinary ad behind an ad tracker (must not be stopped) |
| `fake-redirect.html` (+ `redirect-meta*.html`) | Redirects and click interception, including everything that is **not** stopped |
| `fake-form.html` | Form destinations, credential and card forms, typed values never collected |
| `fake-legitimate.html` | False positives: scary words, real brand links, ordinary ads, a normal login |
| `fake-iframes.html` | Same-origin and cross-origin frames |
| `ads.html`, `click-guard.html`, `fake-login.html`, … | The advertisement matrix and earlier click-guard scenarios |
| `checkout-known-store.html` | Transaction check, **LOW**: a checkout at "Granmart", a made-up store listed as a stand-in for a big store (`data/stores.js`, `DEMO_STORES`). Calm corner card; the order goes through. |
| `checkout-unknown-shop.html` | Transaction check, **MEDIUM**: an honest-looking small quilt shop that isn't a known store. Card with reasons; the order still goes through. |
| `checkout-scam.html` | Transaction check, **HIGH**: "Wa1mart Deals", with a look-alike name, 90% off, a countdown, "we only accept gift cards", and a card form that sends to `collect-payments.example`. The click is held. |

The browser tests serve pages over `https://pages.example/` because a plain-`http` page is itself a warning sign for password and card forms. Some tests also open the page over plain `http` to check that. The three checkouts are served on their own store addresses instead: `https://granmart.example/`, `https://cozy-quilts.example/`, and `https://wa1mart-deals.example/`.

**The checkouts by hand, and for the demo video.** Run `python -m http.server 8000` inside `tests/pages`, load the extension, and open the three pages on the store addresses below. Chrome sends any `*.localhost` address to your own computer, with no setup, and treats it as secure, like `localhost`:
- `http://granmart.localhost:8000/checkout-known-store.html` (LOW)
- `http://cozy-quilts.localhost:8000/checkout-unknown-shop.html` (MEDIUM)
- `http://wa1mart-deals.localhost:8000/checkout-scam.html` (HIGH)

Opened as `http://localhost:8000/...` instead, every page is just "a store we don't know". All three pages use made-up stores and the test card number 4111 1111 1111 1111, and none of them sends anything anywhere, even when the person continues.

## The metrics

| Metric | Definition | Where |
|---|---|---|
| **Scam detection rate** | Scam cases whose verdict is `warn` or `block`, out of all scam cases | `docs/test-results.md` |
| **False-positive rate** | Legitimate cases whose verdict is `warn` or `block`, out of all legitimate cases | same |
| **High-confidence block precision** | Of the cases that received `block`, the share that meet the block criteria below | same |
| **Click protection success** | Of the supported risky-click scenarios, the share where the browser never requested the destination, the page was not navigated there, and a warning appeared | `tests/results/click-protection.json` |
| **Explanation accuracy** | Of the flagged scams that have an expected explanation, the share whose top three reasons (what the person sees first) mention the real evidence and make no wrong claim | `docs/test-results.md` |
| **Usability success** | Share of scenario attempts where the person understood the verdict and chose an appropriate next step without help | `docs/usability-testing.md`: measured with people |

**Block criteria** (written down so the precision number means something): a case deserves a hard block when the destination is on the threat list, or a known brand is impersonated and the destination is not that brand's, or two or more independent strong signs appear together (for example a gift-card payment request plus a request for secrecy). Each corpus case is labelled with this before its result is looked at.

**Explanation accuracy is a permissive check.** It looks for the key evidence (for example the brand's name, or "number address") in the top three reasons and for wrong claims (for example naming the wrong company). A high score means the warnings did not misdescribe the evidence in these cases; it does not mean every sentence is easy to understand. That is what the sessions with older adults are for.

**Reading the numbers.** A high detection rate means nothing without the false-positive rate beside it: an extension that flags every page would catch every scam and fail its purpose. The test set was written alongside the code, so it is a development set. The deliberately hard cases are marked, and every miss and false alarm is listed by name in `docs/test-results.md`. The floors in `tests/metrics.js` stop things getting worse; they are not goals.

## Limits the tests assert on purpose

These are tested as *not stopped*, so the project does not claim more than is true (details in `docs/click-guard-limits.md`):

| Not stopped by the click guard | What still helps |
|---|---|
| Typing or pasting a novel malicious address into the address bar | The browser-level blocklist, but only for addresses on it |
| A page that moves you with its own script (`location`, `window.open`, a script clicking a link, a self-rewriting link, a form that submits to another site, a `<meta refresh>`) | A page redirecting to a **known** dangerous address is still blocked by the browser-level rule (tested) |
| An unknown redirect service | Nothing: the destination cannot be seen |
| A link clicked inside any frame | The ad inside a same-origin ad frame is still read and reported |
| A cross-origin frame (the usual ad-network case) | Counted as unreadable, never guessed at |
| An ad with no recognizable marker, in shadow DOM, or drawn as an image | Page-level and link checks only |

The transaction check has its own limits (not asserted as tests, listed in the README's Known limits): a payment that a website's own script takes without a click on a "pay" button, card boxes inside another website's frame (the usual card-processor case), and how new a website is (that needs an online lookup, and nothing leaves the computer).

## Checks that cannot be automated here

Do these by hand and record the date and result in `docs/integration-checklist.md`:

1. **Extension reload.** A real reload cannot be driven in this headless Chromium (the extension is removed and not loaded again). Reload it at `chrome://extensions` with a page open: the open page should still cancel a risky click and show an in-page warning (the test "lost connection" simulates exactly this by cutting the page's connection), and pages opened afterwards should work normally.
2. **Real Gmail** with a test account (the tests use a Gmail-shaped practice page).
3. **A real screen reader**, Chrome zoom at 200%, and reading aloud on real sites.
4. **Usability sessions** with older adults: `docs/usability-testing.md`.

# SentWhere

A Chrome extension that shows where websites send your data, warns you when something looks wrong, and lets you ask what happened. Everything stays on your device.

![SentWhere showing a problem found on a test site](docs/images/1-verdict.png)

## What it does

- **Warns about leaks:** passwords, card numbers and sign-in tokens sent without encryption, passwords in web addresses or sent to another site, and email addresses shared with known trackers.
- **Shows the traffic:** every request it saw in the last 24 hours, searchable, with third parties and known trackers marked.
- **Answers questions:** "Did a password leak?" or "Who got my data?" It uses Chrome's on-device AI where available, and built-in rules everywhere else. The rules decide the verdict, never the AI.
- **Inspects tokens:** opens the JWT and SAML tokens it sees in a built-in debugger that explains why a login fails.

## Install

It isn't in the Chrome Web Store yet. You need Chrome 138 or later.

1. Download this repository (Code, then Download ZIP) and unzip it.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Choose **Load unpacked** and pick the unzipped folder.
4. Click the SentWhere icon, choose **Agree and start**, then reload a website.

To see a warning, open `https://example.com/?password=test1234`.

## Privacy

- Nothing is recorded until you agree, and you can pause it or delete everything at any time.
- There is no account, server or analytics. The extension's security policy blocks its own pages from making network connections.
- History and warnings are kept for 7 days. Detected passwords, card numbers and email addresses are never saved.
- Tokens are held in memory until you close the browser. You can turn that off.

Read the [privacy policy](https://shubhamshukla82-hub.github.io/sentwhere/privacy-policy.html).

## What it can't do

- It can't prove a site is safe. "Nothing suspicious seen" means only that.
- It doesn't read replies from websites or WebSocket messages, and it can miss data that a site scrambles before sending.
- It warns but doesn't block. Its tracker list is short, and detection is based on patterns, so expect some misses and false alarms.
- Chrome only. Safari doesn't let modern extensions watch network traffic this way.

## Permissions

| Permission | Why |
|---|---|
| All websites, `webRequest` | A leak can happen on any site. Requests are only observed, never changed. |
| `storage` | Your settings, and tokens held in memory. |
| `sidePanel` | Shows results beside the page. |
| `notifications` | Alerts you to serious leaks. |

## Development

No build step and no dependencies.

```bash
npm test                # detection rules
node test/e2e.mjs       # the extension in a temporary Chrome profile, against local test servers
node test/real.mjs https://example.com/   # what would be flagged on real pages
```

The browser tests need Node 22 and `openssl`. They look for Chrome in its usual macOS location; set `CHROME` to use another path.

Found a wrong warning? Open an issue with the site and the warning's title. Please leave out passwords and tokens.

## License

[MIT](LICENSE)

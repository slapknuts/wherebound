# Contributing

Run `scripts/test.sh` before you open a pull request. Add a test for anything that parses, decides, blocks or saves.

## Rules that don't bend

- No reading of app memory. No HTTPS interception, certificates or proxies outside Data sharing.
- Data sharing decrypts only sites the user added and the listed companies, and only in its own browser window. For Mac apps it decrypts nothing, except connections to listed companies of an app the user switched on after trusting a certificate themselves. Wherebound never trusts one for them. It never changes the system proxy or the keychain, and its events never hold web addresses or values.
- Nothing is blocked without a click by the user.
- Never save or log commands, folders, open files, web addresses or packet contents. Never read environment variables.
- The administrator helper stays read-only, with as few requests as possible.
- Nothing new is contacted over the network unless the user asks for it.
- Labels are judgements. Say "likely" and show the reasons.

The Data sharing filter is Python, run by mitmproxy. Test it with a Python that has mitmproxy: `python -m unittest discover Tests/SharingFilter`, and `python Tests/SharingFilter/browser_e2e.py <browser> <mitmdump>` for the whole path. `apps_e2e.py` beside it does the same for apps.

## Keep private data out

Use made-up data in tests, issues and pictures: `example.com`, the addresses `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`, and the user name `sam`. Take pictures with `--sample`, which draws the window itself:

```sh
Wherebound.app/Contents/MacOS/Wherebound --sample --snapshot screenshot.png
```

`--support <folder>` keeps saved blocks and history of a test run away from your own. Settings are still shared.

## Where things are

| Folder | What |
|---|---|
| `Sources/Wherebound` | The app's windows and its model |
| `Sources/WhereboundCore` | Reading connections, naming, judging, history, alerts, blocking |
| `Sources/Privileged`, `Sources/WhereboundHelper` | The only code that may run as root |
| `Sources/CSystem`, `Sources/CHelper` | Small C bridges to macOS |

To improve purpose labels, edit `Sources/WhereboundCore/purpose-rules.json` and add a case to `PurposeTests.swift`. Add names you know from public documentation. Don't paste in lists from other projects, because their licenses may not fit.

To support another blocker, implement `Blocker` in its own file, using only what that product documents. Don't copy code from LuLu or others.

## License

Contributions are accepted under the project's license, GPL-3.0-only. Start new source files with the two SPDX lines the others have.

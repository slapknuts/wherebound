<img src="Resources/icon.png" width="128" alt="">

# Wherebound

Shows which app, script or command on this Mac is connecting to whom, by name, what it is probably for, and lets you block a destination through LuLu or Pi-hole.

![Wherebound with made-up sample data](screenshot.png)

## Build and run it

You need macOS 14 or later and Xcode or its command line tools.

```sh
scripts/build.sh
open Wherebound.app
```

It needs no password and installs nothing. Closing the window quits it, unless alerts, a timed block or the Aegida link need it to go on.

To keep it, move `Wherebound.app` to your Applications folder. Only one copy runs at a time: opening a second one shows the first.

Building it yourself is the recommended way. Wherebound is not signed with a paid Apple certificate, so macOS warns about or blocks a copy downloaded from the internet.

To see real server names, your account must be able to read network packets. Wireshark's installer can set that up (the `access_bpf` group). Without it you still get reverse DNS and owners.

To run the tests: `scripts/test.sh`. To look around with made-up data: `Wherebound.app/Contents/MacOS/Wherebound --sample`.

## What the name labels mean

| Label | Where the name comes from |
|---|---|
| TLS | The app named the server itself when it opened the secure connection. |
| DNS | This Mac looked up that name and got this address. |
| Reverse DNS | The address's owner registered the name. It is often a generic server name. |
| Owner only | No name was seen, so you get the company the address belongs to. |

Company names need a table from iptoasn.com (public domain, PDDL 1.0, about 11 MB). It downloads only when you click Download, and is not refreshed by itself. To refresh it, delete `~/Library/Application Support/Wherebound/ip2asn-combined.tsv.gz` and click Download again.

## What is behind a connection

Select a connection to see the script, full command, working folder, program file, what started it, and its launchd job. The magnifier buttons reveal a file in Finder. Search also matches commands and paths.

- **Files it has open** loads when you open that section. It lists what is open at that moment, which does not mean those files are being sent.
- **Secrets:** likely passwords, tokens and keys are hidden until you click Show secrets. Copy copies what you see. This is a best guess, so check a command before sharing it.
- **Other users' programs:** the command comes from `ps`, which joins arguments with spaces, so it is close but not exact. The folder and open files need administrator access, below.
- **Relative script paths** are worked out from the program's current folder. If it changed folder after starting, the path can be wrong.
- Wherebound can't show which web page or remote file is fetched over HTTPS, because that is encrypted. For unencrypted HTTP it shows the address without anything after a `?`.

## What a connection is probably for

Each connection gets a likely purpose, such as software update, sync, telemetry or AI service, with a confidence and the reasons. It is a judgement, not a fact. When too little is known it says Unknown.

It comes from fixed rules in [purpose-rules.json](Sources/WhereboundCore/purpose-rules.json), which you can read and edit, then rebuild. They look at the destination name, app, program, command words, port, protocol, who signed the program, how much was sent, and how regular the contact is. Wherebound reads only the unencrypted opening of a connection. It doesn't decrypt HTTPS. Only [Data sharing](#data-sharing-optional-off-by-default) does, in its own browser window, if you start it.

**Worth a look** lists connections where at least two odd things come together, for example an unsigned program in a temporary folder, or a login sent without encryption. That is not proof of a problem, and nothing is blocked for you. "This is expected" stops listing that app with that destination.

**Explain with local AI** is optional and asks first. It sends the short summary it shows you to [Ollama](https://ollama.com) on this Mac (`127.0.0.1` only), never to a model hosted elsewhere. The answer may be wrong and changes nothing. Turn it off in Settings.

What the rules can't do:
- The name lists are short and written by hand, so many trackers and services show as Unknown or Web browsing.
- Byte counts and timing come from two-second samples, not every packet.
- A program can use a harmless name or destination to look ordinary. No flag does not mean safe.
- Your own backup script sending a lot to your own server can be listed. Mark it as expected.
- Unencrypted logins are recognised in HTTP, POP3 and SMTP, not IMAP.

The TLS fingerprint shown is JA4, a method by FoxIO (BSD 3-Clause).

## Choose how to block

At the first start Wherebound looks for blockers on this Mac and asks which one to use. Change it later in Settings. Your saved blocks move along, and the old blocker stops enforcing them.

| Choice | What it does |
|---|---|
| LuLu | Blocks names and addresses on this Mac, for every app. If nothing is installed, this is the one to get, from [objective-see.org](https://objective-see.org/products/lulu.html). |
| Pi-hole 6 | Blocks names for every device that uses the Pi-hole. It can't block addresses. |
| Little Snitch | Export only. Wherebound writes a rule group file (`.lsrules`). Little Snitch documents adding one by subscribing to an https address. |
| View only | Blocks nothing. |

AdGuard, Trend Micro, Malwarebytes and others are recognised, but Wherebound knows no supported way to add blocks to them.

**LuLu, once**

Until this is done, blocks are saved but nothing is blocked.

1. Click the LuLu icon in the menu bar and choose Settings.
2. Open the Lists tab and turn on the block list.
3. Paste the full path that the Blocked tab shows into the text box and press Return. There is no Apply button.
4. The Blocked tab then says LuLu is using the list.

Leave the file where it is. macOS does not let LuLu read lists on the Desktop or in Documents or Downloads.

**Pi-hole**

Create an app password in the Pi-hole's web settings, then enter its address and that password. The password goes in your keychain. If the Pi-hole made its own certificate, compare the fingerprint before you trust it. Wherebound tags its entries, and changes only entries with this Mac's tag. "Look for it" asks only `pi.hole` and this Mac's own DNS servers.

Blocks can end by themselves: after an hour, tomorrow, at the next restart, or at a time you set. Wherebound has to be open to end one. If it is closed then, the block ends the next time you open Wherebound. Each block can be undone for 15 seconds and removed at any time.

## Data sharing (optional, off by default)

Limits what websites and Mac apps send to advertising and analytics companies. It uses [mitmproxy](https://mitmproxy.org), a free program you install yourself (`brew install mitmproxy`). It starts by only showing what goes beyond what you allowed. Switch to "Block it" when that looks right.

### Websites

When you pick "Only necessary" on a website, this holds the site to it. It needs Chrome, Brave, Edge, Vivaldi or Chromium.

1. On the Data sharing page, add a site and click Start.
2. Open the protected browser window and use the site there. Make your privacy choice as usual.
3. See what the site sent beyond your choice. When that looks right, switch from "Only show it" to "Block it".

| Part | What it does |
|---|---|
| Your choice | Read from the record OneTrust, Cookiebot or an IAB TCF v2 banner saves. If there is none, what the site tells Google about your choice. You can also set it yourself for each site. Until a choice is seen, only necessary is allowed. |
| Beyond it | Requests from that site to companies on a [hand-written list](Sources/WhereboundCore/sharing-companies.json) of advertising and analytics services, and Google Analytics sent through the site's own server, are blocked. |
| Within it | Email addresses, phone numbers, names and postal addresses are taken out of requests to companies you do allow. You can turn that off. |

**What is decrypted:** only the sites you add and the listed companies, and only in the protected window. All other sites pass through still encrypted. Don't add your bank, health or password sites. Your normal browser, other apps, the system proxy settings and your keychain are not touched. The key is made on this Mac, and only the protected window trusts it.

What it can't do:
- It covers only that browser window, not Safari, your normal browser or other apps.
- Companies that aren't on the list get through, and so does what a site passes on from its own servers.
- It can't read every banner. Set the choice yourself for those sites.
- A new choice counts from the site's next request, so trackers that load in the same moment are judged by the old one.
- If a page hides where a request came from, the request is let through and counted.
- Personal details are found by common names and formats. Unusual, scrambled or binary data can slip by, and is marked "could not be read" where that is known.
- Video calls in that window can connect without the proxy.
- The browser shows a warning about an unsupported command-line flag. That flag is how only this window trusts the key.
- These connections show up in Wherebound and LuLu as mitmdump, not as the browser.

If Wherebound or mitmproxy stops, the protected window has no connection instead of an unprotected one.

### Mac apps

Apps keep no privacy choice that others can read, so you set it: only necessary, or also analytics or advertising, and single destinations to always or never allow. This covers only the app you pick, unlike a block through LuLu.

mitmproxy captures the apps you add with its own network extension, which macOS asks you to allow once. **Nothing is decrypted** and no certificate is needed (one exception is below): an encrypted connection names its destination when it opens, and that decides. Apps that refuse foreign certificates keep working for the same reason.

What it can't do:
- Without a certificate it stops whole connections. It can't see or change what is inside one, so it can't take personal details out of what you allow.
- If an app sends usage data to its maker's own servers, that looks like the app's normal traffic.
- Apps that hide the name (Encrypted Client Hello) or use their own protocols are judged by address or let through.
- The stopped company can see that this Mac tried to connect, but gets no data.
- Safari and apps with built-in web pages share one system process, so they can only be handled together.
- If Wherebound or mitmproxy stops, the apps connect directly again, without these rules.
- Captured connections show up in Wherebound and LuLu as mitmdump, so LuLu's own rules for that app don't apply meanwhile.

**Looking inside (prepared, off):** taking personal details out of what an app may send needs a certificate that your whole account trusts. Wherebound has no button that sets this up. mitmproxy makes an unused certificate when it starts, and it does nothing unless you trust it yourself. If you do, a switch appears for each app, and only its connections to listed companies are decrypted. Anyone who got that certificate's key could then fake secure sites to your apps. An app that refuses the certificate fails once, and is then left encrypted.

## Saved history

History, Saved shows which app contacted what over the last day, week or month. Search it, or show only new destinations.

- Saved: app, script file name, destination, address owner, port, hourly totals, likely purpose and times.
- Never saved: full commands, folders, open files, web addresses, packet contents, or anything inside your home or Tailscale network.
- It is a SQLite file only your account can read, `~/Library/Application Support/Wherebound/history.sqlite`, left out of Time Machine. Hours older than 30 days are deleted. Change that, turn it off or clear it in Settings.
- The list of app and site pairs seen before is kept until you clear history, so alerts know what is new.

**Weekly report** sums up seven days of saved history: ads and analytics, biggest uploads, new destinations and what was worth a look. It is made on this Mac. Nothing leaves it unless you click Export, which saves a text file where you choose.

## Alerts (off by default)

Settings, Alerts tells you the first time an app contacts a new place. It learns quietly first, one day unless you choose otherwise. Names under the same site count as one place, things that happen together become one alert, and there is a daily limit. Browsers are left out unless you include them, and you can mute any app. An alert never stops a connection.

Alerts and timed blocks work only while Wherebound is open. While either is in use, closing the window leaves Wherebound running; quit it from its menu. "Open at login" is a switch in Settings, off by default.

## Who signed a program

Details show who signed the program and whether Apple checked it (notarized). "Not confirmed on this Mac" means no proof is stored here, which is not a fault: Wherebound doesn't ask Apple.

Wherebound remembers the signer of each program it sees. If that changes, the connection is worth a look until you accept the new signer. An update by the same developer is not a change, and neither is an unsigned program that gains a known developer. The signature is checked, but not every file inside the app.

## Profiles

A profile, such as Home or Public Wi-Fi, has its own alert level and can have its own blocks. The one in use is always shown at the bottom of the window. A block applies to all profiles unless you choose otherwise, and switching never deletes one.

Link a network to a profile and Wherebound switches to it there. It recognises the network by its router, needs no location permission, and saves only a keyed hash. On a network it doesn't know it asks and changes nothing. If a network can't be recognised, switch by hand.

With a Pi-hole, switching changes the blocks for every device that uses it.

## Aegida (optional, off by default)

Aegida is a separate security console. If you run one, Wherebound can send it the "worth a look" items you have not marked as expected. Settings, Aegida shows exactly what would be sent before you connect.

- It needs the console's https address and a one-time enrollment code. The key goes in your keychain.
- It sends the same fields as saved history, and nothing else.
- It never asks the console for instructions, so the console can't control Wherebound. Commands queued for it there stay unanswered.
- The console does not close these items by itself. Close them there.

## Administrator access (optional)

"Show administrator details" on a connection fills in the working folder, exact command and open files of programs run by the system or other users. macOS asks for the password; Wherebound never sees it.

- A small helper does this. It answers two questions, "details of this process" and "files this process has open", and nothing else.
- It is copied to `/Library/PrivilegedHelperTools/local.wherebound.helper`, owned by root. Its checksum, owner and permissions are checked before every start.
- It talks only to the Wherebound that started it, and the system sandbox stops it from writing files, using the network or starting programs.
- It stops when Wherebound quits, after 15 minutes without use, after four hours, or when you choose Stop administrator access. Nothing runs at startup.
- Remove it in Settings.
- Without a paid signing certificate, macOS can't prove who built Wherebound. A program that can already change files in your account could change Wherebound before you click Continue.

## Limits

**Blocking**
- With LuLu, a block covers **every app**, and only new connections. For one app only, use LuLu's own rules.
- Blocking a name also blocks its addresses, because LuLu sees only an address for Chrome-type browsers. Other sites on those addresses break too. The ones Wherebound has seen are listed first; there can be more.
- Only the exact name is blocked. Blocking `example.com` does not block `www.example.com`.
- New addresses for a blocked name are added only while Wherebound is open. Old ones stay until you unblock.
- Local, Tailscale-range and reserved addresses are never written. Apple and Tailscale destinations need an extra confirmation.

**Seeing**
- Connections already open when you start Wherebound, and lookups the Mac has cached, often show only reverse DNS or the owner.
- QUIC (UDP 443, used by Chrome-type browsers) is listed, but its server name is not read. DNS can still name it.
- Encrypted DNS and Encrypted Client Hello hide names.
- An app can lie in its TLS name. "Other names on this address" shows what DNS said.
- Connections shorter than two seconds are caught on port 443 only, without byte counts.
- Safari's traffic comes from a shared system process, so it shows as "Safari and WebKit apps".
- Names need your account to be in the `access_bpf` group, which Wireshark's installer can set up. Without it, Wherebound still works with reverse DNS and owners.

## Privacy

Wherebound sends nothing about your connections anywhere, unless you connect Aegida. Commands, paths, open files and anything read from packets stay in memory and are never saved or logged, and environment variables are never kept or shown. The Data sharing results stay in memory too. Saved in `~/Library/Application Support/Wherebound`: the sites you added to Data sharing, its key and the protected browser's own profile, your blocks, the history described above, the owner table, and the connections you marked as expected (app name, destination and a hash of the program path), your profiles, and the signer of each program seen (app name, signer and a hash of the path). A Pi-hole password or Aegida key is kept in your keychain. Reverse lookups, which contain the addresses, go to your normal DNS server.

Early test versions had another name and kept their data in a folder called `Outbound`. If that folder is there, Wherebound goes on using it in place, so a blocker set to its list keeps working.

## More

- [SECURITY.md](SECURITY.md): what Wherebound protects, what it doesn't, and how to report a problem
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [THIRD_PARTY.md](THIRD_PARTY.md): data and methods from others

Wherebound is not affiliated with Objective-See, Pi-hole, Objective Development, Ollama, Apple or any other maker of network tools.

## License

Copyright (C) 2026 slapknuts. Wherebound is free software under the [GNU General Public License, version 3](LICENSE) only. It comes with no warranty. Data and methods from others keep their own licenses, listed in [THIRD_PARTY.md](THIRD_PARTY.md).

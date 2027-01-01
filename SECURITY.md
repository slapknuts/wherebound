# Security

## Reporting a problem

Please don't open a public issue for a security problem. Use **Security > Report a vulnerability** on this repository's GitHub page. Describe what an attacker could do and how to reproduce it. Leave out real commands, connections and passwords.

## What Wherebound can see

- **Packets.** With access to network capture it reads the unencrypted opening of connections, and DNS answers. It never reads app memory. It decrypts HTTPS only through Data sharing, below.
- **Commands.** It shows the command line of your programs, and those of other users through `/bin/ps`. macOS lets every account on a Mac do that, so a password on a command line is visible to other accounts with or without Wherebound. Wherebound hides likely secrets until you ask, by best guess only.
- **Open files and folders** of your own programs, and of others only with administrator access.

## What is saved

Everything is in `~/Library/Application Support/Wherebound` and described in the README's Privacy section. Saved history is readable only by your account and holds no commands, folders, web addresses or contents. It still shows which apps contacted which sites, so treat it as private. It is not encrypted beyond what FileVault does.

## The administrator helper

This is the most sensitive part. It starts only after you choose it and macOS asks for a password.

| Threat | What limits it |
|---|---|
| The helper does more than it should | It accepts two read-only requests. A sandbox stops it from writing files, using the network, starting programs or sending signals. |
| Another program talks to it | It connects only to the process that started it, and checks user, process ID and start time. Wherebound checks that the other end is root and the right program. |
| The file is swapped before it starts | It is copied into a folder only root can change, then its checksum, owner and permissions are checked before each start. |
| It stays behind | It ends with Wherebound, after 15 idle minutes, or after four hours. Nothing starts it at boot. |

**Known gap:** Wherebound has no paid signing certificate. A malicious program that already runs as you could change `Wherebound.app`, and you would then approve the changed helper. Check where your copy comes from, and don't grant administrator access on a Mac you think is compromised.

## Data sharing

Off until you start it. mitmproxy then listens on `127.0.0.1` and decrypts the sites you added and the listed companies, for a separate browser window.

- **Mac apps** you add are captured through mitmproxy's network extension, which its makers signed and macOS asks you to allow. Their connections are passed on or ended, not decrypted, unless you trusted the certificate in `sharing/key-apps` yourself and switched an app on. Trusting it lets anyone who has its key pose as any site to your account's apps, so Wherebound offers no button for it. The extension stays installed until you remove mitmproxy and its Redirector app.
- **The key** is made by mitmproxy on this Mac, in `sharing/key`, in a folder only your account can open. No keychain or system setting trusts it. Someone who gets it could read or change traffic of the protected window only. Delete the `sharing` folder to get rid of it and of that window's profile.
- **Server certificates** are still checked, by mitmproxy for decrypted sites and by the browser for the rest.
- **Passwords** typed on a site you added pass through mitmproxy in the clear, in memory. Nothing of the contents is saved, logged or sent to Wherebound, which gets only site, company, kind and result.
- Programs running as you could change the policy, the filter or mitmproxy. Other accounts on this Mac could use the proxy to reach the internet, but not see your traffic.

## Blocking

- Wherebound doesn't stop traffic itself. LuLu or Pi-hole does. If they are off, nothing is blocked.
- `blocked.txt` and `blocks.json` can be changed by any program running as you.
- Nothing is ever blocked automatically. Rules, alerts, local AI and Aegida can't add a block.

## Names and labels can be wrong

An app chooses the name it sends, and a server's owner chooses its reverse DNS name. Purposes are judgements by fixed rules. Malware can look ordinary, so a missing flag is not proof of safety. Text from the network is cleaned before it is shown, and is never run.

## What Wherebound contacts

| When | What |
|---|---|
| Always | Your DNS server, for reverse lookups of addresses |
| When you click Download | iptoasn.com, for the company table |
| If you choose Pi-hole | The address you enter; "Look for it" asks `pi.hole` and your own DNS servers |
| If you click Explain | Ollama on `127.0.0.1` |
| If you connect Aegida | The console you enter, with "worth a look" items only |

There is no telemetry and no update check.

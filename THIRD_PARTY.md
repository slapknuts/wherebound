# Third-party data and methods

Wherebound itself is GPL-3.0-only. Everything below keeps its own license.

Wherebound has no package dependencies. It uses libraries that come with macOS, including libpcap, SQLite and zlib.

| What | From | License | How it is used |
|---|---|---|---|
| Company table | [iptoasn.com](https://iptoasn.com) | PDDL 1.0 (public domain) | Downloaded by the user, not included here |
| JA4 TLS client fingerprint | [FoxIO](https://github.com/FoxIO-LLC/ja4) | BSD 3-Clause, text below | The method, written anew here. Nothing else from JA4+ is used. |

The purpose rules and the list of shared domain endings were written by hand for Wherebound.

LuLu, Pi-hole, Little Snitch, Ollama and Aegida are separate programs. Wherebound works with them through their files or interfaces and includes none of their code.

## JA4 license

Copyright (c) 2026 FoxIO
All rights reserved.
Software: JA4 (TLS client fingerprinting)

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

- Neither the name of FoxIO nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Programs Wherebound works with

These are separate projects. You install them yourself, and none of their code is in Wherebound.

| Program | By | License | What Wherebound uses it for |
|---|---|---|---|
| [LuLu](https://github.com/objective-see/LuLu) | Objective-See | GPL-3.0 | Blocks the destinations in Wherebound's list |
| [Pi-hole](https://github.com/pi-hole/pi-hole) | Pi-hole, LLC | EUPL | Blocks names for the whole network |
| [Ollama](https://github.com/ollama/ollama) | Ollama | MIT | Runs the local model that explains a connection |
| [Little Snitch](https://www.obdev.at/products/littlesnitch/) | Objective Development | Commercial | Reads the rule files Wherebound exports |
| [Aegida](https://github.com/slapknuts/aegida) | slapknuts | GPL-3.0-or-later | Receives "worth a look" items, if you connect it |

// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation
import Privileged

/// The fixed shell scripts that macOS runs as root after the administrator prompt.
/// Values go in as single-quoted words, never as script text.
enum AdminScript {
    struct Place {
        var folder = Helper.folder, name = Helper.name, owner = "0:0"
        var path: String { folder + "/" + name }
    }

    static func quote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// Installs the helper if the one there is missing or different, checks it, and starts it.
    /// The copy is made first and checked afterwards in a folder only root can change,
    /// so nothing can be swapped between the check and the start.
    static func start(source: String, sha256: String, arguments: [String], place: Place = Place()) -> String {
        """
        set -eu
        PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
        umask 022
        D=\(quote(place.folder)); F=\(quote(place.path)); S=\(quote(source)); H=\(quote(sha256)); O=\(quote(place.owner))
        sum() { env -i /usr/bin/shasum -a 256 < "$1" | cut -c1-64; }
        good() { [ -f "$F" ] && [ ! -L "$F" ] && [ "$(stat -f %u:%g:%Lp "$F")" = "$O:755" ] && [ "$(sum "$F")" = "$H" ]; }
        [ -d "$D" ] || mkdir -m 755 "$D"
        [ ! -L "$D" ] && [ "$(stat -f %u "$D")" = "${O%%:*}" ] || exit 90
        case "$(stat -f %Sp "$D")" in d????-??-?*) ;; *) exit 90;; esac
        if ! good; then
          [ ! -d "$F" ] || exit 91
          T=$(mktemp "$D/.wherebound.XXXXXXXXXX")
          trap 'rm -f "$T"' EXIT
          cat < "$S" > "$T"
          [ "$(sum "$T")" = "$H" ] || exit 92
          chown "$O" "$T"; chmod -N "$T"; chmod 755 "$T"
          mv -f "$T" "$F"
          good || exit 93
        fi
        "$F" \(arguments.map(quote).joined(separator: " ")) </dev/null >/dev/null 2>&1 &
        """
    }

    static func uninstall(place: Place = Place()) -> String { "rm -f \(quote(place.path))" }

    /// AppleScript text. Only the two string literals vary.
    static func appleScript(shell: String, prompt: String) -> String {
        func literal(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        return "do shell script \(literal(shell)) with prompt \(literal(prompt)) with administrator privileges"
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
}

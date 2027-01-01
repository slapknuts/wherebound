// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Text that came from another process. It may hold anything.
public enum Untrusted {
    /// Makes control characters and invisible direction marks visible, so a command
    /// cannot reorder or hide parts of itself on screen.
    public static func clean(_ s: String, limit: Int = 4096) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars.prefix(limit) {
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse:
                out.append(u == "\n" || u == "\t" ? " " : "\u{FFFD}")
            default: out.append(u)
            }
        }
        return String(out) + (s.unicodeScalars.count > limit ? "…" : "")
    }
}

/// Hides likely passwords, tokens and keys in a command. Errs towards hiding.
public enum Secrets {
    public static let mask = "••••••"
    private static let long = "passw(?:or)?d|passwd|passphrase|token|secret|credential|cookie|bearer|signature|api_?key|auth_?key|access_?key|private_?key|authorization"
    private static let words: Set<String> = ["key", "pass", "pwd", "pw", "sig", "pin", "otp", "auth", "oauth", "jwt", "psk"]
    /// A name that contains a long word, or a short one as its own part (api-key, not monkey).
    private static let name = "(?:[\\w.-]*(?:\(long))[\\w.-]*|(?:[\\w.-]*[-_.])?(?:\(words.sorted().joined(separator: "|")))(?:[-_.][\\w.-]*)?)"

    private static func re(_ p: String) -> NSRegularExpression { try! NSRegularExpression(pattern: p, options: [.caseInsensitive]) }
    private static let rules: [(NSRegularExpression, String)] = [
        (re("(://[^/\\s:@]*:)[^\\s/]+(?=@)"), "$1\(mask)"),                                   // user:password@
        (re("(://)[^/\\s:@]{12,}(?=@)"), "$1\(mask)"),                                        // token@
        (re("\\b((?:proxy-)?authorization|(?:set-)?cookie)(\\s*:\\s*)[^\"'\\r\\n]+"), "$1$2\(mask)"), // headers
        (re("\\b(bearer|basic)\\s+[^\\s\"']+"), "$1 \(mask)"),
        (re("(?<![\\w.-])(\(name))([\"']?\\s*[=:]\\s*)(\"[^\"]*\"|'[^']*'|[^\\s\"'&;,}]+)"), "$1$2\(mask)"), // name=value
        (re("(?<!\\S)(--?\(name))(\\s+)(\"[^\"]*\"|'[^']*'|(?!--[a-z])[^\\s\"']+)"), "$1$2\(mask)"),    // --name value inside a string
        (re("\\b(?:sk|pk|rk)[-_][\\w-]{12,}|\\bgh[pousr]_\\w{12,}|\\bgithub_pat_\\w+|\\bglpat-[\\w-]+|\\bxox[a-z]-[\\w-]+|\\bA[KS]IA[A-Z0-9]{12,}|\\bAIza[\\w-]{20,}|\\btskey-[\\w-]+|\\beyJ[\\w-]+\\.[\\w-]+(?:\\.[\\w-]*)?"), mask),
    ]
    private static let run = try! NSRegularExpression(pattern: "[A-Za-z0-9_+=-]{20,}")
    private static let flagName = re("^--?\(name)$")

    public static func masked(_ args: [String]) -> [String] {
        guard let first = args.first else { return [] }
        let program = (first as NSString).lastPathComponent.lowercased()
        var out = [text(first, isProgram: true)], hideNext = false, colonNext = false
        for a in args.dropFirst() {
            if hideNext, !(a.hasPrefix("--") && a.dropFirst(2).first?.isLetter == true) { out.append(mask); hideNext = false; continue }
            hideNext = false
            if colonNext { out.append(afterColon(a)); colonNext = false; continue }
            if flagName.firstMatch(in: a, range: NSRange(a.startIndex..., in: a)) != nil { hideNext = true; out.append(a); continue }
            // Short flags with a well-known secret after them.
            if a == "-u" || a == "-U" || a == "--user" || a == "--proxy-user" { colonNext = true; out.append(a); continue }
            if a.hasPrefix("-u") || a.hasPrefix("-U") || a.hasPrefix("--user=") || a.hasPrefix("--proxy-user="), a.contains(":") { out.append(afterColon(a)); continue }
            if ["mysql", "mysqldump", "mysqladmin", "mariadb", "sshpass"].contains(program), a.hasPrefix("-p") {
                if a == "-p" { hideNext = program == "sshpass"; out.append(a) } else { out.append("-p" + mask) }
                continue
            }
            if (program == "redis-cli" && a == "-a") || (program == "curl" && (a == "-b" || a == "-E")) { hideNext = true; out.append(a); continue }
            out.append(text(a))
        }
        return out
    }

    private static func afterColon(_ a: String) -> String {
        guard let c = a.firstIndex(of: ":") else { return text(a) }
        return a[...c] + mask
    }

    static func text(_ s: String, isProgram: Bool = false) -> String {
        var t = s
        for (r, with) in rules { t = r.stringByReplacingMatches(in: t, range: NSRange(t.startIndex..., in: t), withTemplate: with) }
        return isProgram ? t : maskRuns(t)
    }

    /// Long random-looking strings, except in plain file paths.
    private static func maskRuns(_ s: String) -> String {
        s.split(separator: " ", omittingEmptySubsequences: false).map { part -> String in
            let w = String(part)
            let value = w.split(separator: "=", maxSplits: 1).last.map(String.init) ?? w
            if ["/", "~", "./", "../"].contains(where: value.hasPrefix) { return w }
            // Base64 may hold slashes, and then looks a little like a relative path.
            if value.contains("/"), !value.contains("."), !value.contains(":"), value.count >= 24, random(value.filter { $0 != "/" }),
               value.split(separator: "/").contains(where: { $0.count >= 16 }) { return w.replacingOccurrences(of: value, with: mask) }
            var out = w
            for m in run.matches(in: w, range: NSRange(w.startIndex..., in: w)).reversed() {
                guard let r = Range(m.range, in: w), let o = Range(m.range, in: out) else { continue }
                // Keep "name=" in front of a random value.
                let token = String(w[r])
                let eq = token.dropLast(2).lastIndex(of: "=")
                let tail = eq.map { String(token[token.index(after: $0)...]) } ?? token
                if tail.count >= 20, random(tail) { out.replaceSubrange(o, with: (eq.map { String(token[...$0]) } ?? "") + mask) }
            }
            return out
        }.joined(separator: " ")
    }

    private static func random(_ s: String) -> Bool {
        let digit = s.contains(where: \.isNumber), upper = s.contains(where: \.isUppercase), lower = s.contains(where: \.isLowercase)
        guard digit, upper || lower else { return false }
        return (upper && lower) || s.count >= 32
    }
}

public enum ScriptRef: Equatable, Sendable {
    case file(String)
    case module(String)
    case inline
}

/// Finds the script an interpreter runs, from its arguments.
public enum Interpreter {
    private struct Rules { var inline: Set<String> = [], module: Set<String> = [], file: Set<String> = [], value: Set<String> = [], sub: Set<String> = [], cluster = "" }

    private static func rules(_ program: String) -> Rules? {
        let base = program.lowercased()
        let n = String(base.prefix { $0.isLetter })
        guard base.dropFirst(n.count).allSatisfy({ $0.isNumber || $0 == "." || $0 == "-" }) else { return nil }
        switch n {
        case "python", "pythonw", "pypy": return Rules(inline: ["-c"], module: ["-m"], value: ["-W", "-X", "--check-hash-based-pycs"], cluster: "cm")
        case "node", "nodejs":
            return Rules(inline: ["-e", "--eval", "-p", "--print", "-pe"],
                         value: ["-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file", "--title"], sub: ["inspect"])
        case "deno", "bun": return Rules(inline: ["eval", "-e"], value: ["-c", "--config"], sub: ["run"])
        case "ruby": return Rules(inline: ["-e"], value: ["-I", "-r", "-C", "-E"], cluster: "e")
        case "perl": return Rules(inline: ["-e", "-E"], value: ["-I"], cluster: "eE")
        case "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh":
            return Rules(inline: ["-c"], value: ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"], cluster: "c")
        case "php": return Rules(inline: ["-r"], file: ["-f"], value: ["-d", "-c"])
        case "osascript": return Rules(inline: ["-e"], value: ["-l", "-s"])
        case "java":
            return Rules(module: ["-m", "--module"], file: ["-jar"],
                         value: ["-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules", "--add-opens", "--add-exports", "--add-reads"])
        case "lua", "tclsh", "rscript": return Rules(inline: ["-e"])
        default: return nil
        }
    }

    public static func isInterpreter(_ program: String) -> Bool { rules(program) != nil }

    /// `cwd` resolves relative paths. Without it a relative path stays as it was typed.
    public static func script(program: String, args: [String], cwd: String?) -> ScriptRef? {
        guard let r = rules(program) else { return nil }
        let java = program.lowercased() == "java"
        var i = 1, subAllowed = true
        func next() -> String? { i + 1 < args.count ? args[i + 1] : nil }
        func resolve(_ p: String) -> ScriptRef? {
            guard !p.isEmpty, p != "-" else { return nil }
            if p.hasPrefix("/") { return .file((p as NSString).standardizingPath) }
            if p.contains("://") { return .file(p) }
            guard let cwd else { return .file(p) }
            return .file(((cwd as NSString).appendingPathComponent(p) as NSString).standardizingPath)
        }
        while i < args.count {
            let a = args[i]
            if r.inline.contains(a) { return .inline }
            if r.module.contains(a) { return next().map { .module($0) } }
            if r.file.contains(a) { return next().flatMap(resolve) }
            if r.value.contains(a) { i += 2; continue }
            if a == "--" { return next().flatMap(resolve) }
            if (a.hasPrefix("-") || a.hasPrefix("+")) && a.count > 1 {
                // "-uc" holds several flags; the last letter may start inline code.
                if !a.hasPrefix("--"), a.hasPrefix("-"), let last = a.last, r.cluster.contains(last), a.dropFirst().allSatisfy(\.isLetter) {
                    return r.module.contains("-\(last)") ? next().map { .module($0) } : .inline
                }
                i += 1; continue
            }
            if subAllowed, r.sub.contains(a) { subAllowed = false; i += 1; continue }
            return java ? .module(a) : resolve(a)
        }
        return nil
    }
}

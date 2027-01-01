// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Groups names the way people think of them: cdn3.shop.example.co.uk belongs to example.co.uk.
public enum Site {
    /// Endings under which separate owners register names. A short hand-written list,
    /// so a rare ending groups a little too broadly.
    private static let shared: Set<String> = {
        var s = Set<String>()
        for c in ["uk", "au", "nz", "jp", "kr", "za", "br", "in", "il", "tr", "mx", "ar", "cn", "tw", "hk", "sg", "my", "th", "id", "ph", "vn", "ua", "pl", "pt", "es", "gr", "co", "pe", "ve", "eg", "sa", "ke", "ng"] {
            for p in ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"] { s.insert(p + "." + c) }
        }
        return s.union(["github.io", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app", "herokuapp.com", "fly.dev", "onrender.com", "web.app", "firebaseapp.com",
                        "cloudfront.net", "azurewebsites.net", "blob.core.windows.net", "azureedge.net", "blogspot.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "myshopify.com", "duckdns.org"])
    }()

    public static func of(_ name: String) -> String {
        let p = name.split(separator: ".")
        for n in [4, 3, 2] where p.count > n && shared.contains(p.suffix(n).joined(separator: ".")) { return p.suffix(n + 1).joined(separator: ".") }
        if p.count == 2, shared.contains(name) { return name }
        return p.suffix(2).joined(separator: ".")
    }

    /// The group for a connection: its site, else the address owner, else the address.
    public static func of(_ c: Connection) -> String {
        if c.name.source >= .dns { return of(c.name.name) }
        if let o = c.owner { return o }
        return c.name.source == .reverseDNS ? of(c.name.name) : c.key.remote.ip.description
    }
}

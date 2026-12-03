import Foundation

public struct BrowserSite: Equatable {
    public let host: String
    public let origin: String
    public let hasExplicitPort: Bool
    public var website: String { hasExplicitPort ? origin : host }

    public init?(origin: String) {
        guard let url = URLComponents(string: origin), url.scheme == "https",
              url.user == nil, url.password == nil, url.path.isEmpty, url.query == nil, url.fragment == nil,
              let host = url.encodedHost?.lowercased(), !host.isEmpty, host.count <= 253,
              !host.hasSuffix("."),
              origin == "https://\(host)\(url.port.map { ":\($0)" } ?? "")"
        else { return nil }
        if let port = url.port, !(1...65535).contains(port) || port == 443 { return nil }
        self.host = host
        self.origin = origin
        self.hasExplicitPort = url.port != nil
    }

    static func fromMessage(_ msg: [String: Any], legacyHost: Bool = false) -> Self? {
        guard let raw = msg["host"] as? String else { return nil }
        if legacyHost && msg["origin"] == nil {
            var host = raw.lowercased()
            while host.hasSuffix(".") { host.removeLast() }
            guard let site = Self(origin: "https://\(host)"), site.host == host else { return nil }
            return site
        }
        guard let origin = msg["origin"] as? String, let site = Self(origin: origin), site.host == raw else { return nil }
        return site
    }

    public func matches(hosts: [String], origins: [String]) -> Bool {
        hasExplicitPort ? origins.contains(origin) : hosts.contains(host)
    }

    /// Website editor input may include a path. Only the HTTPS origin is saved.
    public static func fromWebsite(_ input: String) -> Self? {
        let absolute = input.contains("://") ? input : "https://\(input)"
        guard let url = URLComponents(string: absolute), let scheme = url.scheme?.lowercased(),
              ["http", "https"].contains(scheme), url.user == nil, url.password == nil,
              let host = url.encodedHost?.lowercased(), !host.isEmpty
        else { return nil }
        if let port = url.port, port != (scheme == "https" ? 443 : 80) {
            return scheme == "https" ? Self(origin: "https://\(host):\(port)") : nil
        }
        let legacyHost = host.hasSuffix(".") ? String(host.dropLast()) : host
        return Self(origin: "https://\(legacyHost)")
    }
}

/// A validated `fill_request` from the extension (SPEC §12.2).
public struct FillRequest: Equatable {
    public enum Mode: String { case login, username, signup, totp, identity }

    public let reqId: String
    public let mode: Mode
    /// Normalised host to show in "Fill into <host>?" and to match entries on.
    public let site: BrowserSite
    public var host: String { site.host }
    public var origin: String { site.origin }
    public let username: String?
    /// 32×32 PNG (≤ 8 KiB) if the extension sent one and it checks out.
    public let faviconPNG: Data?
    /// The login the user picked in the field dropdown, if any. The app fills
    /// it without the panel only if it matches `host`.
    public let entryId: String?
    /// "Save new login" from the field menu: what the user typed in the
    /// page's password field, to save instead of a generated one (signup only).
    public let password: String?

    /// Parses and checks a message. The host must agree with the origin.
    public init?(_ m: [String: Any]) {
        guard (m["v"] as? Int) == 1, (m["type"] as? String) == "fill_request",
              let reqId = m["req_id"] as? String, !reqId.isEmpty, reqId.count <= 64,
              let mode = (m["mode"] as? String).flatMap(Mode.init(rawValue:)),
              let site = BrowserSite.fromMessage(m), !site.hasExplicitPort || mode != .identity
        else { return nil }
        self.reqId = reqId
        self.mode = mode
        self.site = site
        self.username = (m["username"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        self.password = mode == .signup ? (m["password"] as? String).flatMap { !$0.isEmpty && $0.count <= 1024 ? $0 : nil } : nil
        self.entryId = (m["entry_id"] as? String).flatMap {
            !$0.isEmpty && $0.count <= 20 && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) ? $0 : nil
        }
        self.faviconPNG = (m["favicon_png"] as? String)
            .flatMap { Data(base64Encoded: $0) }
            .flatMap { FillRequest.isFavicon($0) ? $0 : nil }
    }

    /// Default name for a new login: the site's main domain without the TLD,
    /// capitalised. "github.com" -> "Github", "app.example.co.uk" -> "Example".
    public var siteName: String { FillRequest.siteName(host) }

    public static func siteName(_ host: String) -> String {
        var labels = host.split(separator: ".").map(String.init)
        if labels.last?.allSatisfy(\.isNumber) ?? true { return host } // IP address or empty
        guard labels.count >= 2 else { return host.prefix(1).uppercased() + host.dropFirst() }
        labels.removeLast() // TLD
        // Second-level registries such as co.uk, com.au, gouv.fr.
        if labels.count >= 2, ["co", "com", "org", "net", "gov", "gouv", "ac", "edu", "ne", "or"].contains(labels.last!) {
            labels.removeLast()
        }
        let main = labels.last!
        return main.prefix(1).uppercased() + main.dropFirst()
    }

    /// PNG signature and a 32×32 IHDR (SPEC §10).
    public static func isFavicon(_ d: Data) -> Bool {
        let b = [UInt8](d)
        guard b.count >= 24, b.count <= 8 * 1024,
              b[0..<8].elementsEqual([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        else { return false }
        let be = { (i: Int) in b[i..<i + 4].reduce(0) { $0 << 8 | Int($1) } }
        return be(16) == 32 && be(20) == 32
    }
}

/// A matching login for the field dropdown: no secrets.
public struct LoginSummary: Equatable {
    public let id: String
    public let name: String
    public let username: String?
    public init(id: String, name: String, username: String?) {
        self.id = id
        self.name = name
        self.username = username
    }

    var message: [String: Any] {
        var m: [String: Any] = ["id": id, "name": name]
        if let username { m["username"] = username }
        return m
    }
}

/// What the app answers to a fill request.
public enum FillReply {
    case fill(username: String?, password: String?, totp: String?)
    /// Name, email, phone and address for a form, keyed like SPEC §12.2
    /// (`first_name`, `last_name`, `email`, `phone`, `street`, `city`,
    /// `postcode`, `region`, `country`).
    case identity([String: String])
    /// Create Login's password changed (regenerated or edited) before
    /// "Fill & Save": the page shows it at once. Does not end the request.
    case preview(password: String)
    case cancel
    case error(code: String)

    func message(for req: FillRequest) -> [String: Any] {
        var m: [String: Any] = ["v": 1, "req_id": req.reqId, "origin": req.origin]
        switch self {
        case let .fill(username, password, totp):
            m["type"] = "fill"
            m["host"] = req.host
            if let username { m["username"] = username }
            if let password { m["password"] = password }
            if let totp { m["totp"] = totp }
        case let .identity(fields):
            m["type"] = "fill"
            m["host"] = req.host
            m["identity"] = fields
        case let .preview(password):
            m["type"] = "fill_preview"
            m["host"] = req.host
            m["password"] = password
        case .cancel:
            m["type"] = "cancel"
        case let .error(code):
            m["type"] = "error"
            m["code"] = code
        }
        return m
    }
}

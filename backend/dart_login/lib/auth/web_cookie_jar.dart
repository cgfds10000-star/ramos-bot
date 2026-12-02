// Cookie handling for the Web script's requests.Session / http.cookiejar.
// Keep quoted and escaped values verbatim. dart:io Cookie rejects some values
// accepted by requests (for example rur="CLN\054123\054456").
import 'dart:io';

class _WebCookie {
  final String name, value, domain, path;
  final bool secure, httpOnly;
  final DateTime? expires;
  _WebCookie({
    required this.name,
    required this.value,
    required this.domain,
    required this.path,
    required this.secure,
    this.httpOnly = false,
    this.expires,
  });
  Map<String, dynamic> toJson() => {
    'name': name,
    'value': value,
    'domain': domain,
    'path': path,
    'secure': secure,
    'httpOnly': httpOnly,
    'expires': expires?.toUtc().toIso8601String(),
  };
}

// Same iteration order as Python's nested domain -> path -> name dictionaries.
class WebCookieJar {
  final Map<String, Map<String, Map<String, _WebCookie>>> _domains = {};
  final DateTime Function() _now;
  WebCookieJar({DateTime Function()? now}) : _now = now ?? DateTime.now;
  Iterable<_WebCookie> get _all sync* {
    for (final paths in _domains.values) {
      for (final names in paths.values) {
        yield* names.values;
      }
    }
  }

  void clearCookies() => _domains.clear();
  void _set(_WebCookie cookie) {
    final names = _domains
        .putIfAbsent(cookie.domain, () => {})
        .putIfAbsent(cookie.path, () => {});
    if (cookie.expires != null && !cookie.expires!.isAfter(_now())) {
      names.remove(cookie.name);
    } else {
      names[cookie.name] = cookie;
    }
  }

  void _removeExpired() {
    final expired = _all
        .where((c) => c.expires != null && !c.expires!.isAfter(_now()))
        .toList();
    for (final c in expired) {
      _domains[c.domain]?[c.path]?.remove(c.name);
    }
  }

  List<Map<String, dynamic>> cookieSnapshot() {
    _removeExpired();
    return _all.map((c) => c.toJson()).toList();
  }

  static bool _allowedDomain(String value) => {
    'instagram.com',
    'www.instagram.com',
    'accountscenter.instagram.com',
  }.contains(value.replaceFirst(RegExp(r'^\.'), '').toLowerCase());
  static bool _validName(String value) =>
      value.isNotEmpty && !RegExp(r'[\x00-\x20\x7f;=,]').hasMatch(value);
  static bool _validValue(String value) =>
      !RegExp(r'[\r\n\x00]').hasMatch(value);

  void restoreCookies(Object? value) {
    if (value is! List) return;
    for (final row in value.whereType<Map>()) {
      final name = row['name'], text = row['value'], domain = row['domain'];
      if (name is! String ||
          text is! String ||
          domain is! String ||
          !_validName(name) ||
          !_validValue(text) ||
          !_allowedDomain(domain)) {
        continue;
      }
      final path = row['path'];
      _set(
        _WebCookie(
          name: name,
          value: text,
          domain: domain.toLowerCase(),
          path: path is String && path.startsWith('/') ? path : '/',
          secure: row['secure'] == true,
          httpOnly: row['httpOnly'] == true,
          expires: DateTime.tryParse(row['expires']?.toString() ?? ''),
        ),
      );
    }
  }

  List<_WebCookie> _for(String host, Uri url) {
    _removeExpired();
    final matches = <({int index, _WebCookie cookie})>[];
    var index = 0;
    for (final c in _all) {
      final domain = c.domain.replaceFirst(RegExp(r'^\.'), '');
      // requests' default Netscape cookie policy sends host-only cookies to
      // subdomains too. This matters after an allowed instagram.com -> www redirect.
      final domainMatches = host == domain || host.endsWith('.$domain');
      final pathMatches =
          url.path == c.path ||
          (url.path.startsWith(c.path) &&
              (c.path.endsWith('/') ||
                  url.path.substring(c.path.length).startsWith('/')));
      if (domainMatches &&
          pathMatches &&
          (!c.secure || url.scheme == 'https')) {
        matches.add((index: index, cookie: c));
      }
      index++;
    }
    matches.sort((a, b) {
      final byPath = b.cookie.path.length.compareTo(a.cookie.path.length);
      return byPath == 0 ? a.index.compareTo(b.index) : byPath;
    });
    return matches.map((c) => c.cookie).toList();
  }

  String cookieHeaderFor(String host, Uri url) =>
      _for(host, url).map((c) => '${c.name}=${c.value}').join('; ');
  String cookieValueFor(String host, Uri url, String name) =>
      _for(
        host,
        url,
      ).where((c) => c.name == name).map((c) => c.value).firstOrNull ??
      '';

  // Compatibility for consumers that need a typed simple cookie, such as
  // sessionid/ds_user_id. HTTP transmission uses the unmodified raw header above.
  List<Cookie> cookiesFor(String host, Uri url) {
    final result = <Cookie>[];
    for (final c in _for(host, url)) {
      try {
        result.add(
          Cookie(c.name, c.value)
            ..domain = c.domain
            ..path = c.path
            ..secure = c.secure
            ..httpOnly = c.httpOnly
            ..expires = c.expires,
        );
      } on FormatException {
        /* Raw escaped values remain in the header and snapshot. */
      }
    }
    return result;
  }

  void acceptCookies(String host, Uri url, List<String> values) {
    for (final text in values) {
      if (!_validValue(text)) continue;
      final parts = _parts(text);
      if (parts.isEmpty) continue;
      final equals = parts.first.indexOf('=');
      if (equals <= 0) continue;
      final name = parts.first.substring(0, equals).trim();
      final value = parts.first.substring(equals + 1).trim();
      if (!_validName(name)) continue;
      final attributes = <String, String?>{};
      for (final item in parts.skip(1)) {
        final at = item.indexOf('=');
        final key = (at < 0 ? item : item.substring(0, at))
            .trim()
            .toLowerCase();
        if (attributes.containsKey(key))
          continue; // Python uses the first attribute.
        var attribute = at < 0 ? null : item.substring(at + 1).trim();
        if (attribute != null &&
            attribute.length >= 2 &&
            attribute.startsWith('"') &&
            attribute.endsWith('"')) {
          attribute = attribute.substring(1, attribute.length - 1);
        }
        attributes[key] = attribute;
      }
      var domain = host.toLowerCase();
      final specifiedDomain = attributes['domain'];
      if (specifiedDomain != null) {
        final raw = specifiedDomain.toLowerCase().replaceFirst(
          RegExp(r'^\.'),
          '',
        );
        if (host != raw && !host.endsWith('.$raw')) continue;
        domain = '.$raw';
      }
      if (!_allowedDomain(domain)) continue;
      final slash = url.path.lastIndexOf('/');
      var path = attributes['path'];
      if (path == null || !path.startsWith('/')) {
        path = slash <= 0 ? '/' : url.path.substring(0, slash);
      }
      DateTime? expires;
      final maxAge = attributes['max-age'];
      if (maxAge != null) {
        final seconds = int.tryParse(maxAge);
        if (seconds == null) continue;
        // Limit only the representation: both larger values exceed cookie lifetime.
        expires = _now().add(
          Duration(seconds: seconds.clamp(-1, 253402300799)),
        );
      } else if (attributes['expires'] != null) {
        try {
          expires = HttpDate.parse(attributes['expires']!);
        } on HttpException {
          /* An unrecognized expiration becomes a session cookie. */
        }
      }
      _set(
        _WebCookie(
          name: name,
          value: value,
          domain: domain,
          path: path,
          secure: attributes.containsKey('secure'),
          httpOnly: attributes.containsKey('httponly'),
          expires: expires,
        ),
      );
    }
  }

  // http.cookiejar.parse_ns_headers splits Netscape cookie attributes at
  // semicolons even inside a quoted value. Preserve the resulting value verbatim.
  static List<String> _parts(String text) =>
      text.split(';').map((part) => part.trim()).toList();
}

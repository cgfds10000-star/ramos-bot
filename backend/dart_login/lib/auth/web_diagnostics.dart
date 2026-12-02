// Redact secrets before exporting diagnostic text.
String redactWebText(String value, Iterable<String> secrets) {
  var text = value.replaceAll(RegExp(r'[\x00-\x1f\x7f]'), ' ');
  // Redact before limiting length, so truncation cannot leave a partial token.
  final private = secrets.where((v) => v.isNotEmpty).toSet().toList()
    ..sort((a, b) => b.length.compareTo(a.length));
  for (final secret in private) {
    text = text.replaceAll(
      RegExp(RegExp.escape(secret), caseSensitive: false),
      '[dado omitido]',
    );
  }
  text = text.replaceAll(
    RegExp(r'https?://[^\s<>]+', caseSensitive: false),
    '[endereco omitido]',
  );
  text = text.replaceAll(
    RegExp(r'[^\s<>"\x27]+@[^\s<>"\x27]+'),
    '[email omitido]',
  );
  text = text.replaceAll(RegExp(r'#PWD_[^\s]+'), '[senha omitida]');
  text = text.replaceAll(
    RegExp(
      r'\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b',
      caseSensitive: false,
    ),
    '[id omitido]',
  );
  text = text.replaceAll(
    RegExp(
      r'\b(?:[0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}|[0-9]{1,2}[-/][0-9]{1,2}[-/][0-9]{4})\b',
    ),
    '[data omitida]',
  );
  text = text.replaceAll(RegExp(r'[A-Za-z0-9+/_=-]{24,}'), '[token omitido]');
  text = text.replaceAll(RegExp(r'[0-9]{4,}'), '[numero omitido]');
  text = text
      .replaceAll(RegExp(r'<[^>]*>'), '')
      .replaceAll(RegExp(r'\s+'), ' ')
      .trim();
  return text.length <= 300 ? text : '${text.substring(0, 300)}…';
}

import 'dart:convert';
import 'bloks_parser.dart';

const _aacKey = 'CAA_ACCOUNT_ACCESS_CONTEXT:aac';

class CaaAccessContext {
  final String value, source;
  final int records;
  CaaAccessContext(this.value, this.source, this.records);
  Map<String, dynamic> diagnostic() => {
    'aac_presente': value.isNotEmpty,
    'origem_aac': source,
    'registros_aac': records,
  };
}

Object? _structure(Object? value) {
  for (var layer = 0; layer < 3 && value is String; layer++) {
    if (value.length > 4 * 1024 * 1024) return null;
    try {
      value = jsonDecode(value);
    } on FormatException {
      return null;
    }
  }
  return value;
}

String _recordValue(Map record) {
  final initial = record['initial'];
  if (initial is String && initial.trim().isNotEmpty) return initial;
  final lispy = record['initial_lispy'];
  if (lispy is String && lispy.length <= 524288) {
    final start = lispy.indexOf('"');
    if (start >= 0) {
      try {
        final literal = LiteralParser(lispy, start).read();
        if (literal is String && literal.trim().isNotEmpty) return literal;
      } on FormatException {
        // A malformed literal does not provide a usable context.
      }
    }
  }
  return '';
}

CaaAccessContext _result(Iterable<Map> records, String source) {
  final candidates = <String>{};
  var count = 0;
  for (final record in records) {
    if (record['key'] != _aacKey) continue;
    count++;
    final value = _recordValue(record);
    if (value.isNotEmpty) candidates.add(value);
  }
  if (candidates.length > 1) {
    throw const FormatException('Conflicting CAA access contexts');
  }
  return CaaAccessContext(candidates.isEmpty ? '' : candidates.single,
      source, count);
}

CaaAccessContext readCaaAccessContext(Object? response) {
  final root = _structure(response);
  final layout = _structure(root is Map ? root['layout'] : null);
  final payload = _structure(layout is Map ? layout['bloks_payload'] : null);
  final data = _structure(payload is Map ? payload['data'] : null);
  // Match Python's bloks_extract_aac: read the dedicated state table before
  // walking the layout. A large tree can exhaust responseValues' node budget
  // before it reaches this table, although a valid server AAC is present.
  if (data is List) {
    final records = <Map>[];
    for (final node in data) {
      final decoded = _structure(node);
      if (decoded is! Map) continue;
      final record = decoded.containsKey('data')
          ? _structure(decoded['data']) : decoded;
      if (record is Map) records.add(record);
    }
    final canonical = _result(records, 'tabela_bloks');
    if (canonical.records > 0) return canonical;
  }
  // Preserve the previous support for alternate JSON response envelopes.
  return _result(responseValues(response).whereType<Map>(), 'busca_limitada');
}

String readAttestationNonce(Map<String, dynamic> response) {
  final value = response['challenge_nonce'];
  return value is String && value.trim().isNotEmpty ? value : '';
}

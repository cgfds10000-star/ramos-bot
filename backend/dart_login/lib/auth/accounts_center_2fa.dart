// Accounts Center Web protocol observed in the supplied HAR, entries 25,
// 49, 52, 53, 60, 62 and 63. Captured credentials and keys are never templates.
// Scoped identity confirmation follows the official web client, matching the
// Python flow validated by the account owner before this app integration.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart' show sha256;
import 'package:html/parser.dart' as html;

import 'totp.dart';
import 'web_session_transport.dart'
    show WebSessionReply, WebSessionTransport, encryptWebPassword;

const accountsCenterOrigin = 'https://accountscenter.instagram.com';
const accountsCenterTwoFactorUrl =
    '$accountsCenterOrigin/password_and_security/two_factor/';
const accountsCenterViewerUrl =
    'https://www.instagram.com/api/v1/accounts/current_user/?edit=true';
const accountsCenterUserAgent =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
const accountsCenterDocuments = {
  'FXAccountsCenterTwoFactorStartRootQuery': '28496391756646675',
  'FXAccountsCenterTwoFactorSelectMethodDialogQuery': '27911757155160445',
  'FXAccountsCenterTwoFactorTOTPQRCodeDialogQuery': '34225209650459057',
  'useFXSettingsTwoFactorGenerateTOTPKeyMutation': '9837172312995248',
  'FXAccountsCenterTwoFactorConfirmCodeDialogQuery': '26277751381877270',
  'useFXSettingsTwoFactorEnableTOTPMutation': '29164158613231327',
  'FXAccountsCenterTwoFactorOutroDialogQuery': '40818031931129633',
  'TwoStepVerificationRootQuery': '26677319665197312',
  'useTwoStepVerificationSendCodeMutation': '27297512486584094',
  'useTwoFactorLoginValidateCodeMutation': '29046425138349150',
};
const _twoFactorActions = {'two_factor_enable', 'two_factor_update'};

class AccountsCenterFailure implements Exception {
  final String kind, message;
  final bool rejected;
  AccountsCenterFailure(this.kind, this.message, {this.rejected = false});
  @override
  String toString() => message;
}

class AccountsCenterReauthRequired extends AccountsCenterFailure {
  final Map<String, dynamic> _challenge;
  AccountsCenterReauthRequired(this._challenge)
    : super(
        'reauth',
        'O Instagram exige confirmar sua identidade para liberar a chave.',
        rejected: true,
      );
}

class AccountsCenterAccessPrompt {
  final String method, destination;
  const AccountsCenterAccessPrompt(this.method, this.destination);
  bool get isPassword => method == 'PASSWORD';
  String get label => switch (method) {
    'PASSWORD' => 'Senha desta conta',
    'EMAIL' => 'Código recebido por e-mail',
    'SMS' => 'Código recebido por SMS',
    'WHATSAPP' => 'Código recebido pelo WhatsApp',
    'TOTP' => 'Código do autenticador atual',
    'BACKUP_CODES' => 'Código de recuperação existente',
    _ => 'Código de confirmação',
  };
}

String _uuid() {
  final random = Random.secure();
  final bytes = List.generate(16, (_) => random.nextInt(256));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  final h = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}';
}

String _newDeviceId() =>
    base64UrlEncode(List.generate(16, (_) => Random.secure().nextInt(256)))
        .replaceAll('=', '');

String _id(Object? value) =>
    (value is String || value is int) &&
        RegExp(r'^[1-9][0-9]{0,29}$').hasMatch(value.toString())
    ? value.toString()
    : '';

const _webNavigationHosts = {
  'instagram.com',
  'www.instagram.com',
  'accountscenter.instagram.com',
};
bool _trustedNavigation(Uri uri) =>
    uri.scheme == 'https' &&
    uri.userInfo.isEmpty &&
    uri.port == 443 &&
    _webNavigationHosts.contains(uri.host);

String _navigationKind(Uri uri) {
  final path = uri.path.toLowerCase();
  if (path.startsWith('/accounts/login')) return 'login';
  if (path.startsWith('/challenge') ||
      path.startsWith('/checkpoint') ||
      path.startsWith('/accounts/confirm_email') ||
      path.startsWith('/accounts/secure'))
    return 'verificacao';
  if (path.startsWith('/consent')) return 'consentimento';
  if (path.startsWith('/accounts/logout') ||
      path.startsWith('/accounts/disabled') ||
      path.startsWith('/accounts/suspended'))
    return 'restricao_conta';
  return 'navegacao_interna';
}

// Routing words only; redirect queries can carry private SSO credentials.
String _safeNavigationPath(Uri uri) {
  const words = {
    'accounts',
    'account',
    'center',
    'accounts_center',
    'sso',
    'auth',
    'oauth',
    'authorize',
    'redirect',
    'continue',
    'login',
    'logout',
    'web',
    'settings',
    'password_and_security',
    'two_factor',
    'challenge',
    'checkpoint',
    'consent',
    'confirm_email',
    'secure_account',
    'disabled',
    'suspended',
  };
  return '/${uri.pathSegments.where((s) => s.isNotEmpty).map((s) => words.contains(s) ? s : '[oculto]').join('/')}${uri.path.endsWith('/') ? '/' : ''}';
}

// Read JSON module data, never execute JavaScript or import a HAR session.
Map<String, dynamic> accountsCenterConfiguration(
  String content, {
  required String authenticatedIdentity,
}) {
  final document = html.parse(content);
  final modules = <String, Map>{};
  final hidden = <String, String>{};
  for (final input in document.querySelectorAll('input[type="hidden"]')) {
    final name = input.attributes['name'];
    if (const {'lsd', 'fb_dtsg', 'jazoest', 'av'}.contains(name)) {
      hidden[name!] = input.attributes['value'] ?? '';
    }
  }
  final pending = <Object?>[];
  for (final script in document.querySelectorAll('script')) {
    try {
      pending.add(jsonDecode(script.text));
    } on FormatException {
      // Executable scripts are not a configuration source.
    }
  }
  var budget = 100000;
  while (pending.isNotEmpty && budget-- > 0) {
    final value = pending.removeLast();
    if (value is Map) {
      pending.addAll(value.values);
    } else if (value is List) {
      if (value.length > 2 && value[0] is String && value[2] is Map) {
        modules[value[0] as String] = value[2] as Map;
      }
      pending.addAll(value);
    }
  }
  String token(Object? value) =>
      value is String &&
          value.isNotEmpty &&
          value.length <= 8192 &&
          !RegExp(r'[\x00\r\n]').hasMatch(value)
      ? value
      : '';
  final lsd = token(modules['LSD']?['token'] ?? hidden['lsd']);
  final dtsg = token(
    modules['DTSGInitialData']?['token'] ??
        modules['DTSGInitData']?['token'] ??
        hidden['fb_dtsg'],
  );
  if (lsd.isEmpty || dtsg.isEmpty) {
    throw AccountsCenterFailure(
      'configuration',
      'A Central de Contas não forneceu os tokens da sessão autenticada. Entre novamente na mesma conta.',
    );
  }
  final user = modules['CurrentUserInitialData'] ?? {};
  final relay = modules['RelayAPIConfigDefaults'] ?? {};
  // In the HAR __user=0 while av/actor_id identify the Instagram viewer.
  // Existing accounts use a verified fbid_v2. A freshly created account can
  // identify its own logged-in viewer from this authenticated page instead.
  final serverActors = [
    relay['actorID'],
    hidden['av'],
    user['NON_FACEBOOK_USER_ID'],
    user['USER_ID'],
    user['IG_USER_EIMU'],
  ].map(_id).where((s) => s.isNotEmpty).toList();
  final actor =
      [
        relay['actorID'],
        hidden['av'],
        user['NON_FACEBOOK_USER_ID'],
        user['USER_ID'],
        user['IG_USER_EIMU'],
        authenticatedIdentity,
      ].map(_id).where((s) => s.isNotEmpty).firstOrNull ??
      '';
  if (actor.isEmpty) {
    throw AccountsCenterFailure(
      'identity',
      'A conta da sessão não foi identificada.',
    );
  }
  final fields = <String, String>{
    'av': actor,
    '__user': _id(user['USER_ID']).isEmpty ? '0' : _id(user['USER_ID']),
    '__a': '1',
    '__comet_req': '24',
    'lsd': lsd,
    'fb_dtsg': dtsg,
    'jazoest': token(hidden['jazoest']).isNotEmpty
        ? hidden['jazoest']!
        : '2${dtsg.runes.fold<int>(0, (a, b) => a + b)}',
  };
  final site = modules['SiteData'] ?? {};
  for (final row in const {
    'haste_session': '__hs',
    'client_revision': '__rev',
    'hsi': '__hsi',
    '__spin_r': '__spin_r',
    '__spin_b': '__spin_b',
    '__spin_t': '__spin_t',
    'pr': 'dpr',
  }.entries) {
    final value = site[row.key];
    if (value is String || value is num) fields[row.value] = value.toString();
  }
  return {
    'fields': fields,
    'actor_id': actor,
    'actor_from_server': serverActors.isNotEmpty,
    'csrf': token(modules['InstagramSecurityConfig']?['csrf_token']),
    'entry_nonce': token(modules['ServerNonce']?['ServerNonce']),
  };
}

class AccountsCenterKey {
  final String key, id;
  AccountsCenterKey(this.key, this.id);
}

class AccountsCenterTwoFactor {
  final WebSessionTransport http;
  final DateTime Function() now;
  void Function(DateTime)? onServerDate;
  final List<Map<String, dynamic>> trace = [];
  DateTime? retryAt;
  String _deviceId = _newDeviceId();
  String _userId = '', _accountId = '', _actorId = '', _sessionDigest = '';
  String _expectedUsername = '', _selectedUsername = '';
  String _cookieSessionDigest = '', _validatedSessionDigest = '';
  bool _accountVerified = false;
  bool? _twoFactorEnabled;
  bool? get twoFactorEnabled => _twoFactorEnabled;
  String _generationId = '', _generatedKeyId = '';
  String _activationId = '', _activatedKeyId = '';
  Map<String, dynamic>? _configuration;
  Map<String, dynamic>? _accessChallenge, _accessRoot;
  AccountsCenterAccessPrompt? accessPrompt;
  final Set<String> _acceptedAccessActions = {};
  DateTime? _serverDate;
  Stopwatch? _serverElapsed;
  int _count = 0;
  int? lastHttp;
  String lastOperation = '';
  String lastHost = '', lastPath = '';

  AccountsCenterTwoFactor({WebSessionTransport? http, DateTime Function()? now})
    : http =
          http ??
          WebSessionTransport(
            userAgent:
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                'AppleWebKit/537.36 (KHTML, like Gecko) '
                'Chrome/158.0.0.0 Safari/537.36',
          ),
      now = now ?? DateTime.now;

  bool hasActivationFor(String keyId) =>
      keyId.isNotEmpty &&
      _generatedKeyId == keyId &&
      _activatedKeyId == keyId &&
      _activationId.isNotEmpty;

  String get bindingContext => sha256
      .convert(
        utf8.encode(jsonEncode([_userId, _accountId, _actorId, _deviceId])),
      )
      .toString();

  void discardEnrollment() {
    _generationId = '';
    _generatedKeyId = '';
    _activationId = '';
    _activatedKeyId = '';
  }

  Map<String, dynamic> securityState() => {
    'schema': 1,
    'user_id': _userId,
    'account_id': _accountId,
    'actor_id': _actorId,
    'device_id': _deviceId,
    'generation_id': _generationId,
    'key_id': _generatedKeyId,
    'activation_id': _activationId,
    'activated_key_id': _activatedKeyId,
  };

  void restoreSecurity(Object? value, {required String userId}) {
    if (value is! Map || value['schema'] != 1 || value['user_id'] != userId)
      return;
    final device = value['device_id'];
    if (device is! String || !RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(device))
      return;
    _deviceId = device;
    _userId = userId;
    _accountId = _id(value['account_id']);
    _actorId = _id(value['actor_id']);
    String uuid(Object? v) =>
        v is String &&
            RegExp(r'^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$').hasMatch(v)
        ? v
        : '';
    _generationId = uuid(value['generation_id']);
    _activationId = uuid(value['activation_id']);
    _generatedKeyId = _id(value['key_id']);
    _activatedKeyId = _id(value['activated_key_id']);
    _configuration = null;
    _sessionDigest = '';
  }

  Map<String, dynamic> diagnostic() => {
    'revisao': 'accounts-center-har-5-reauth-api',
    'host': Uri.parse(accountsCenterOrigin).host,
    'rota': '/api/graphql/',
    'sessao_preparada':
        _configuration != null && _validatedSessionDigest.isNotEmpty,
    'identidade_selecionada': _accountId.isNotEmpty,
    'dispositivo_preservado': _deviceId.isNotEmpty,
    'resposta_ativacao_confirmada': hasActivationFor(_generatedKeyId),
    'operacao_atual': lastOperation,
    'http': lastHttp,
    'host_atual': lastHost,
    'rota_atual': lastPath,
    'transporte': http.transportName,
    'runtime': http.runtimeInfo,
    'sessao_web_validada': _validatedSessionDigest.isNotEmpty,
    'conta_validada': _accountVerified,
    'algum_metodo_2fa_ativo': _twoFactorEnabled,
    'confirmacao_identidade_pendente': accessPrompt != null,
    'etapas': trace.map((row) => Map<String, dynamic>.from(row)).toList(),
  };

  Future<WebSessionReply> _request(
    String method,
    Uri uri, {
    Map<String, String> fields = const {},
    Map<String, String> headers = const {},
    bool followBootstrapRedirects = false,
    int redirectCount = 0,
    Set<String>? redirectHistory,
  }) async {
    final allowed =
        uri.host == 'accountscenter.instagram.com' &&
            (method == 'GET' &&
                    uri.path == '/password_and_security/two_factor/' ||
                method == 'POST' && uri.path == '/api/graphql/') ||
        method == 'GET' && uri.toString() == accountsCenterViewerUrl ||
        followBootstrapRedirects && method == 'GET' && _trustedNavigation(uri);
    if (uri.scheme != 'https' ||
        !allowed ||
        uri.userInfo.isNotEmpty ||
        uri.port != 443) {
      throw AccountsCenterFailure(
        'host',
        'O fluxo da Central de Contas mudou de endereço.',
      );
    }
    if (retryAt != null && retryAt!.isAfter(now())) {
      throw AccountsCenterFailure(
        'rate_limit',
        'Aguarde o prazo informado pelo Instagram.',
      );
    }
    lastHttp = null;
    lastHost = uri.host;
    lastPath = followBootstrapRedirects
        ? _safeNavigationPath(uri)
        : uri.path + (uri.query == 'edit=true' ? '?edit=true' : '');
    late WebSessionReply reply;
    final httpTraceStart = http.requestTrace.length;
    try {
      reply = await http.request(
        method,
        uri,
        fields: fields,
        headers: {
          'User-Agent': accountsCenterUserAgent,
          'Accept-Language': 'pt-BR,pt;q=0.9',
          'Sec-CH-UA': '"Chromium";v="158", "Google Chrome";v="158", "Not_A Brand";v="99"',
          'Sec-CH-UA-Mobile': '?0',
          'Sec-CH-UA-Platform': '"Windows"',
          if (method == 'GET' &&
              (followBootstrapRedirects ||
                  uri.toString() == accountsCenterTwoFactorUrl)) ...{
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Sec-Fetch-Dest': 'document',
            'Sec-Fetch-Mode': 'navigate',
            'Sec-Fetch-Site': 'none',
            'Sec-Fetch-User': '?1',
            'Upgrade-Insecure-Requests': '1',
          } else ...{
            'Accept': '*/*',
            'Sec-Fetch-Dest': 'empty',
            'Sec-Fetch-Mode': 'cors',
            'Sec-Fetch-Site': 'same-origin',
          },
          ...headers,
        },
      );
    } catch (_) {
      throw AccountsCenterFailure(
        'network',
        'A requisição da Central de Contas não foi concluída. A etapa não foi repetida.',
      );
    } finally {
      if (followBootstrapRedirects) {
        for (final row in http.requestTrace.skip(httpTraceStart)) {
          row['caminho'] = _safeNavigationPath(uri);
        }
      }
    }
    lastHttp = reply.status;
    if (trace.isNotEmpty && trace.last['operacao'] == lastOperation) {
      trace.last.addAll({
        'http': reply.status,
        'host': lastHost,
        'caminho': lastPath,
      });
    }
    if (const {301, 302, 303, 307, 308}.contains(reply.status)) {
      final raw = reply.headers['location'];
      Uri? next;
      if (raw != null) {
        try {
          next = uri.resolve(raw).removeFragment();
        } on FormatException {
          /* reject below */
        }
      }
      final trusted = next != null && _trustedNavigation(next);
      final kind = next == null ? 'ausente' : _navigationKind(next);
      final history = redirectHistory ?? <String>{uri.toString()};
      final canFollow =
          followBootstrapRedirects &&
          method == 'GET' &&
          trusted &&
          kind == 'navegacao_interna' &&
          redirectCount < 5 &&
          !history.contains(next.toString());
      if (trace.isNotEmpty && trace.last['operacao'] == lastOperation) {
        trace.last['redirecionamento'] = {
          'localizacao_presente': raw != null,
          'host': trusted ? next.host : 'outro',
          'destino_seguro': trusted,
          'tipo_destino': kind,
          if (trusted) 'caminho_destino': _safeNavigationPath(next),
          'seguido': canFollow,
          if (!canFollow)
            'motivo': !trusted
                ? 'destino_nao_permitido'
                : kind != 'navegacao_interna'
                ? 'autenticacao_ou_verificacao'
                : method != 'GET' || !followBootstrapRedirects
                ? 'etapa_nao_repetida'
                : redirectCount >= 5
                ? 'limite_redirecionamentos'
                : 'ciclo_redirecionamentos',
        };
      }
      if (canFollow) {
        history.add(next.toString());
        trace.add({
          'operacao': lastOperation,
          'salto': redirectCount + 1,
          'http': null,
        });
        return _request(
          'GET',
          next,
          headers: headers,
          followBootstrapRedirects: true,
          redirectCount: redirectCount + 1,
          redirectHistory: history,
        );
      }
      if (trusted &&
          kind == 'navegacao_interna' &&
          followBootstrapRedirects &&
          (redirectCount >= 5 || history.contains(next.toString()))) {
        throw AccountsCenterFailure(
          'redirect',
          'A entrada da Central de Contas entrou em um ciclo de redirecionamentos. Nenhuma ativação foi enviada.',
        );
      }
      throw AccountsCenterFailure(
        'authentication',
        'O Instagram redirecionou a sessão (HTTP ${reply.status}). Entre novamente na mesma conta para continuar o 2FA.',
      );
    }
    final date = reply.headers['date'];
    if (date != null) {
      try {
        _serverDate = HttpDate.parse(date).toUtc();
        _serverElapsed = Stopwatch()..start();
        onServerDate?.call(_serverDate!);
      } on HttpException {
        /* keep clock */
      }
    }
    if (reply.status == 429) {
      final raw = reply.headers['retry-after'];
      final seconds = raw == null ? null : int.tryParse(raw);
      if (seconds != null && seconds >= 0) {
        retryAt = now().add(Duration(seconds: seconds));
      } else if (raw != null) {
        try {
          retryAt = HttpDate.parse(raw).toUtc();
        } on HttpException {
          /* no deadline */
        }
      }
      throw AccountsCenterFailure(
        'rate_limit',
        'O Instagram pediu uma pausa na configuração do 2FA.',
        rejected: true,
      );
    }
    return reply;
  }

  void _attachSession(String userId, String session, String csrf, String mid) {
    if (_id(userId).isEmpty ||
        session.isEmpty ||
        _userId.isNotEmpty && _userId != userId) {
      throw AccountsCenterFailure(
        'identity',
        'A sessão de 2FA não pertence a esta conta.',
      );
    }
    final digest = sha256.convert(utf8.encode('$userId\n$session')).toString();
    if (_cookieSessionDigest == digest) return;
    final uri = Uri.parse(accountsCenterViewerUrl);
    // Preserve the authenticated requests.Session when it
    // already has this account. Do not replace it with an Android session.
    final same =
        http.cookieValueFor(uri.host, uri, 'sessionid') == session &&
        http.cookieValueFor(uri.host, uri, 'ds_user_id') == userId &&
        http.cookieValueFor(
              'accountscenter.instagram.com',
              Uri.parse(accountsCenterTwoFactorUrl),
              'sessionid',
            ) ==
            session &&
        http.cookieValueFor(
              'accountscenter.instagram.com',
              Uri.parse(accountsCenterTwoFactorUrl),
              'ds_user_id',
            ) ==
            userId;
    if (!same) {
      http.clearCookies();
      http.restoreCookies([
        for (final row in {
          'sessionid': session,
          'ds_user_id': userId,
          if (csrf.isNotEmpty) 'csrftoken': csrf,
          if (mid.isNotEmpty) 'mid': mid,
        }.entries)
          {
            'name': row.key,
            'value': row.value,
            'domain': '.instagram.com',
            'path': '/',
            'secure': true,
            'httpOnly': true,
          },
      ]);
    }
    _userId = userId;
    _cookieSessionDigest = digest;
    _validatedSessionDigest = '';
    _accountVerified = false;
    _sessionDigest = '';
    _configuration = null;
    _twoFactorEnabled = null;
    _accessChallenge = null;
    _accessRoot = null;
    accessPrompt = null;
    _acceptedAccessActions.clear();
  }

  Future<Map<String, dynamic>> validateSession({
    required String userId,
    required String session,
    String csrf = '',
    String mid = '',
  }) async {
    _attachSession(userId, session, csrf, mid);
    _validatedSessionDigest = '';
    _accountVerified = false;
    lastOperation = 'validar_sessao_web';
    final row = <String, dynamic>{'operacao': lastOperation, 'http': null};
    trace.add(row);
    final reply = await _request(
      'GET',
      Uri.parse(accountsCenterViewerUrl),
      headers: {
        'Referer': 'https://www.instagram.com/',
        'X-IG-App-ID': '936619743392459',
        if (csrf.isNotEmpty) 'X-CSRFToken': csrf,
      },
    );
    final envelope = _decodeResponse(reply, row);
    final user = envelope['user'];
    row['status_servidor'] = envelope['status'] == 'ok' ? 'ok' : 'outro';
    row['conta_confere'] = user is Map && _id(user['pk']) == userId;
    if (envelope['status'] != 'ok' ||
        user is! Map ||
        _id(user['pk']) != userId ||
        user['username'] is! String ||
        !RegExp(r'^[A-Za-z0-9_.]{1,30}$')
            .hasMatch(user['username'] as String)) {
      _validatedSessionDigest = '';
      throw AccountsCenterFailure(
        'authentication',
        'A sessão Web não confirmou a mesma conta. Entre novamente na conta conectada para continuar o 2FA.',
      );
    }
    final accountId = _id(user['fbid_v2']);
    row['identidade_central_presente'] = accountId.isNotEmpty;
    if (accountId.isEmpty || _accountId.isNotEmpty && _accountId != accountId) {
      throw AccountsCenterFailure(
        'identity',
        'A sessão Web não confirmou o identificador desta conta na Central de Contas.',
      );
    }
    _accountId = accountId;
    _validatedSessionDigest = _cookieSessionDigest;
    _accountVerified = true;
    return {
      'pk': userId,
      'username': user['username'],
      'fbid_v2': accountId,
      'username_verified': true,
      'validation_source': 'viewer_web',
    };
  }

  // The native login supplies the authenticated account/session.
  // Center's own authenticated root must confirm the exact Instagram username.
  // Root reads are provisional; mutations stay disabled until it confirms
  // the logged-in Instagram viewer and its selected identity.
  Future<Map<String, dynamic>> validateAccountSession({
    required String userId,
    required String username,
    required String session,
    String csrf = '',
    String mid = '',
  }) async {
    if (!RegExp(r'^[A-Za-z0-9_.]{1,30}$').hasMatch(username)) {
      throw AccountsCenterFailure(
        'identity',
        'A sessão não confirmou o usuário desta conta.',
      );
    }
    _attachSession(userId, session, csrf, mid);
    _expectedUsername = username;
    _accountVerified = false;
    _validatedSessionDigest = _cookieSessionDigest;
    try {
      await open(
        userId: userId,
        accountId: _accountId,
        session: session,
        csrf: csrf,
        mid: mid,
        refreshStatus: true,
        deriveAccountIdentity: true,
      );
      _accountVerified = true;
      return {
        'pk': userId,
        'username': _selectedUsername,
        'fbid_v2': _accountId,
        'username_verified': true,
        'validation_source': 'central_contas_usuario_exato',
      };
    } catch (_) {
      _validatedSessionDigest = '';
      _accountVerified = false;
      _configuration = null;
      rethrow;
    }
  }

  Map<String, dynamic> _decodeResponse(
    WebSessionReply reply,
    Map<String, dynamic> row,
  ) {
    var text = reply.text.trimLeft();
    if (text.startsWith('for (;;);')) text = text.substring(9).trimLeft();
    Object? decoded;
    try {
      decoded = jsonDecode(text);
    } on FormatException {
      /* metadata only */
    }
    row['json'] = decoded is Map;
    if (decoded is! Map) {
      throw AccountsCenterFailure(
        'format',
        'A API Web não devolveu um JSON reconhecido (HTTP ${reply.status}).',
      );
    }
    const safeRoots = {
      'data',
      'errors',
      'error',
      'errorCode',
      'payload',
      '__ar',
      'jsmods',
      'extensions',
      'redirect',
      'redirect_uri',
      'user',
      'status',
      'message',
      'error_type',
    };
    row['campos_resposta'] =
        decoded.keys.whereType<String>().where(safeRoots.contains).toList()
          ..sort();
    String type(Object? v) => v == null
        ? 'nulo'
        : v is Map
        ? 'objeto'
        : v is List
        ? 'lista'
        : v is String
        ? 'texto'
        : v is bool
        ? 'booleano'
        : 'numero';
    row['tipo_data'] = decoded.containsKey('data')
        ? type(decoded['data'])
        : 'ausente';
    row['tipo_payload'] = decoded.containsKey('payload')
        ? type(decoded['payload'])
        : 'ausente';
    final errorCode = decoded['error'] ?? decoded['errorCode'];
    if (errorCode is int && errorCode > 0 && errorCode < 1000000000) {
      row['codigo_erro_ajax'] = errorCode;
      throw AccountsCenterFailure(
        'ajax',
        'A API Web recusou esta etapa (código $errorCode). O corpo da resposta não foi incluído no diagnóstico.',
        rejected: true,
      );
    }
    if (reply.status != 200) {
      throw AccountsCenterFailure(
        'http',
        'A API Web recusou esta etapa (HTTP ${reply.status}).',
      );
    }
    return Map<String, dynamic>.from(decoded);
  }

  Future<void> open({
    required String userId,
    required String accountId,
    required String session,
    String csrf = '',
    String mid = '',
    bool refreshStatus = false,
    bool deriveAccountIdentity = false,
  }) async {
    if (_id(userId).isEmpty ||
        !deriveAccountIdentity && _id(accountId).isEmpty ||
        session.isEmpty) {
      throw AccountsCenterFailure(
        'identity',
        'A sessão não trouxe o fbid_v2 da conta. A configuração do 2FA foi interrompida.',
      );
    }
    if ((_userId.isNotEmpty && _userId != userId) ||
        (accountId.isNotEmpty &&
            _accountId.isNotEmpty &&
            _accountId != accountId)) {
      throw AccountsCenterFailure(
        'identity',
        'O registro de 2FA pertence a outra conta.',
      );
    }
    final digest = sha256.convert(utf8.encode('$userId\n$session')).toString();
    if (_validatedSessionDigest != digest ||
        accountId.isNotEmpty && _accountId != accountId) {
      throw AccountsCenterFailure(
        'authentication',
        'Valide a sessão Web desta conta antes de configurar o 2FA.',
      );
    }
    if (_configuration != null && _sessionDigest == digest) {
      if (refreshStatus) await _refreshStatus();
      return;
    }
    _userId = userId;
    _accountId = accountId;
    _configuration = null;
    lastOperation = 'bootstrap';
    trace.add({'operacao': 'bootstrap', 'http': null});
    final reply = await _request(
      'GET',
      Uri.parse(accountsCenterTwoFactorUrl),
      followBootstrapRedirects: true,
    );
    if (reply.status != 200) {
      throw AccountsCenterFailure(
        'authentication',
        'A Central de Contas não aceitou a sessão desta conta. Entre novamente para continuar.',
      );
    }
    final config = accountsCenterConfiguration(
      reply.text,
      authenticatedIdentity: accountId,
    );
    final actor = config['actor_id'] as String;
    if (deriveAccountIdentity && config['actor_from_server'] != true) {
      throw AccountsCenterFailure(
        'authentication',
        'A Central de Contas não confirmou uma sessão autenticada da Central de Contas.',
      );
    }
    if (_generatedKeyId.isNotEmpty &&
        _actorId.isNotEmpty &&
        _actorId != actor &&
        !hasActivationFor(_generatedKeyId)) {
      throw AccountsCenterFailure(
        'context',
        'A chave pendente foi gerada em outro contexto da Central de Contas.',
      );
    }
    final cookieId = http.cookieValueFor(
      'accountscenter.instagram.com',
      Uri.parse(accountsCenterTwoFactorUrl),
      'ds_user_id',
    );
    if (cookieId.isNotEmpty && cookieId != userId) {
      throw AccountsCenterFailure(
        'identity',
        'A Central de Contas devolveu a sessão de outra conta.',
      );
    }
    _actorId = actor;
    _configuration = config;
    try {
      await _refreshStatus();
      _sessionDigest = digest;
    } catch (_) {
      _configuration = null;
      rethrow;
    }
  }

  Future<void> _refreshStatus() async {
    final data = await _graphql('FXAccountsCenterTwoFactorStartRootQuery', {
      'interface': 'IG_WEB',
    });
    final node = _node(data);
    final identities = node['identities_v2'];
    final instagram = identities is List
        ? identities
              .whereType<Map>()
              .where(
                (v) =>
                    _id(v['id']).isNotEmpty &&
                    v['identity_type'] == 'IG_USER' &&
                    v['platform_info'] is Map &&
                    (v['platform_info'] as Map)['type'] == 'INSTAGRAM',
              )
              .toList()
        : <Map>[];
    if (_expectedUsername.isNotEmpty) {
      final selected = instagram
          .where(
            (v) =>
                v['display_name'] is String &&
                (v['display_name'] as String)
                        .replaceFirst(RegExp(r'^@'), '')
                        .toLowerCase() ==
                    _expectedUsername.toLowerCase(),
          )
          .toList();
      if (selected.length != 1 ||
          _accountId.isNotEmpty && _accountId != _id(selected.single['id'])) {
        throw AccountsCenterFailure(
          'identity',
          'A Central de Contas não confirmou o mesmo usuário do login.',
        );
      }
      _accountId = _id(selected.single['id']);
      _selectedUsername = (selected.single['display_name'] as String)
          .replaceFirst(RegExp(r'^@'), '');
    }
    final matches = identities is List
        ? identities
              .whereType<Map>()
              .where(
                (v) =>
                    v['id']?.toString() == _accountId &&
                    v['identity_type'] == 'IG_USER' &&
                    v['platform_info'] is Map &&
                    (v['platform_info'] as Map)['type'] == 'INSTAGRAM',
              )
              .length
        : 0;
    if (matches != 1) {
      throw AccountsCenterFailure(
        'identity',
        'A Central de Contas não confirmou a conta selecionada para o 2FA.',
      );
    }
    final statuses = node['accounts_with_two_factor_status_v2'];
    final selected = statuses is List
        ? statuses
              .whereType<Map>()
              .where((v) => v['account_id']?.toString() == _accountId)
              .toList()
        : <Map>[];
    if (selected.length != 1 ||
        selected.single['is_two_factor_enabled'] is! bool) {
      _twoFactorEnabled = null;
      throw AccountsCenterFailure(
        'contract',
        'A Central de Contas não confirmou o estado de 2FA desta conta.',
      );
    }
    _twoFactorEnabled = selected.single['is_two_factor_enabled'] as bool;
  }

  Map _node(Map data) {
    final settings = data['fxcal_settings'];
    final node = settings is Map ? settings['node'] : null;
    if (node is! Map)
      throw AccountsCenterFailure(
        'contract',
        'A Central de Contas devolveu uma etapa não reconhecida.',
      );
    return node;
  }

  Future<Map<String, dynamic>> _graphql(
    String operation,
    Map<String, dynamic> variables,
  ) async {
    final config = _configuration,
        document = accountsCenterDocuments[operation];
    if (config == null ||
        document == null ||
        _validatedSessionDigest.isEmpty ||
        _validatedSessionDigest != _cookieSessionDigest ||
        !_accountVerified &&
            operation != 'FXAccountsCenterTwoFactorStartRootQuery') {
      throw AccountsCenterFailure(
        'configuration',
        'Prepare a sessão da Central de Contas antes desta etapa.',
      );
    }
    lastOperation = operation;
    final fields = Map<String, String>.from(config['fields'] as Map)
      ..addAll({
        '__req': (++_count).toRadixString(36),
        'fb_api_caller_class': 'RelayModern',
        'fb_api_req_friendly_name': operation,
        'server_timestamps': 'true',
        'doc_id': document,
        'variables': jsonEncode(variables),
      });
    final headers = <String, String>{
      'Origin': accountsCenterOrigin,
      'Referer': accountsCenterTwoFactorUrl,
      'X-FB-LSD': fields['lsd']!,
      'X-FB-Friendly-Name': operation,
      'X-IG-App-ID': '936619743392459',
      'X-ASBD-ID': '359341',
      if ((config['entry_nonce'] as String).isNotEmpty)
        'X-FB-Entry-Nonce': config['entry_nonce'] as String,
      if ((config['csrf'] as String).isNotEmpty)
        'X-CSRFToken': config['csrf'] as String,
    };
    final row = <String, dynamic>{'operacao': operation, 'http': null};
    trace.add(row);
    final reply = await _request(
      'POST',
      Uri.parse('$accountsCenterOrigin/api/graphql/'),
      fields: fields,
      headers: headers,
    );
    row['http'] = reply.status;
    var decoded = _decodeResponse(reply, row);
    final payload = decoded['payload'];
    if (!decoded.containsKey('data') &&
        payload is Map &&
        (payload.containsKey('data') || payload.containsKey('errors'))) {
      row['envelope'] = 'ajax_payload';
      decoded = Map<String, dynamic>.from(payload);
    }
    final errors = decoded['errors'];
    if (errors is List && errors.isNotEmpty) {
      for (final error in errors.whereType<Map>()) {
        Object? secured;
        final description = error['description'];
        if (description is String && description.length <= 32768) {
          try {
            secured = jsonDecode(description);
          } on FormatException {
            /* no raw body in diagnostic */
          }
        }
        if (secured is Map && secured['challenge_type'] != null) {
          final same = secured['account_id']?.toString() == _accountId;
          row['verificacao_exigida'] = {
            'tipo': secured['challenge_type'] == 'reauth' ? 'reauth' : 'outra',
            'conta_confere': same,
            'acao_2fa': _twoFactorActions.contains(secured['sensitive_action']),
          };
          if (same &&
              secured['challenge_type'] == 'reauth' &&
              _twoFactorActions.contains(secured['sensitive_action']) &&
              secured['encrypted_context'] is String &&
              (secured['encrypted_context'] as String).isNotEmpty &&
              (secured['encrypted_context'] as String).length <= 16384) {
            final mutationRoot = switch (operation) {
              'useFXSettingsTwoFactorGenerateTOTPKeyMutation' =>
                'xfb_two_factor_generate_totp_key',
              'useFXSettingsTwoFactorEnableTOTPMutation' =>
                'xfb_two_factor_enable_totp',
              _ => null,
            };
            if (mutationRoot != null &&
                decoded['data'] is Map &&
                (decoded['data'] as Map)[mutationRoot] != null) {
              throw AccountsCenterFailure(
                'contract',
                'A alteração retornou dados parciais. Nenhuma solicitação será repetida.',
              );
            }
            throw AccountsCenterReauthRequired(
              Map<String, dynamic>.from(secured),
            );
          }
          throw AccountsCenterFailure(
            'verification',
            'O Instagram exigiu outra verificação de segurança para esta conta.',
            rejected: true,
          );
        }
        if (error['summary'] == 'Secured Action' ||
            error['requires_reauth'] == true) {
          throw AccountsCenterFailure(
            'verification',
            'O Instagram exigiu reautenticação, mas não confirmou o contexto dessa etapa.',
            rejected: true,
          );
        }
      }
      row['graphql_recusado'] = true;
      row['erros_graphql'] = [
        for (final error in errors.take(8).whereType<Map>())
          {
            if (error['code'] is int &&
                error['code'] > 0 &&
                error['code'] < 1000000000)
              'codigo': error['code'],
            if (const {
              'CRITICAL',
              'ERROR',
              'WARNING',
            }.contains(error['severity']))
              'severidade': error['severity'],
          },
      ];
      throw AccountsCenterFailure(
        'graphql',
        'O Instagram exigiu outra verificação ou recusou esta etapa do 2FA. Confira o diagnóstico.',
        rejected: decoded['data'] == null,
      );
    }
    final data = decoded['data'];
    if (data is! Map)
      throw AccountsCenterFailure(
        'contract',
        'A resposta não confirmou esta etapa do 2FA.',
      );
    return Map<String, dynamic>.from(data);
  }

  Future<AccountsCenterAccessPrompt> beginAccessVerification(
    AccountsCenterReauthRequired failure,
  ) async {
    final challenge = failure._challenge;
    final action = challenge['sensitive_action'];
    if (challenge['challenge_type'] != 'reauth' ||
        challenge['account_id']?.toString() != _accountId ||
        !_twoFactorActions.contains(action)) {
      throw AccountsCenterFailure(
        'identity',
        'A confirmação não pertence ao 2FA desta conta.',
      );
    }
    if (_acceptedAccessActions.contains(action) ||
        _acceptedAccessActions.length >= 2) {
      throw AccountsCenterFailure(
        'verification',
        'O Instagram voltou a exigir uma confirmação já aceita. Nenhum código foi reenviado.',
      );
    }
    if (accessPrompt != null &&
        _accessChallenge?['encrypted_context'] ==
            challenge['encrypted_context'])
      return accessPrompt!;
    final context = challenge['encrypted_context'] as String;
    final data = await _graphql('TwoStepVerificationRootQuery', {
      'doesRequireTwoFacData': true,
      'encryptedContext': context,
      'isLoginChallenges': false,
      'isPreAuthentication': false,
    });
    final defaultMethod = data['xfb_two_factor_login_default_method'];
    final details = defaultMethod is Map ? defaultMethod['method'] : null;
    final method = details is Map ? details['method'] : null;
    if (!const {
      'EMAIL',
      'SMS',
      'WHATSAPP',
      'PASSWORD',
      'TOTP',
      'BACKUP_CODES',
    }.contains(method)) {
      throw AccountsCenterFailure(
        'verification',
        'O Instagram exige um método de confirmação que não está disponível neste fluxo.',
      );
    }
    final management = data['fx_accounts_management'];
    final accounts = management is Map ? management['accounts'] : null;
    if (accounts is List &&
        !accounts.whereType<Map>().any(
          (v) => v['id']?.toString() == _accountId,
        )) {
      throw AccountsCenterFailure(
        'identity',
        'A confirmação de identidade retornou outra conta.',
      );
    }
    final destination = (details as Map)['method_representation'];
    if (destination != null &&
        (destination is! String ||
            destination.length > 320 ||
            RegExp(r'[\x00-\x1f]').hasMatch(destination))) {
      throw AccountsCenterFailure(
        'contract',
        'O destino de confirmação retornou um formato inesperado.',
      );
    }
    trace.last['metodo_confirmacao'] = method;
    if (const {'EMAIL', 'SMS', 'WHATSAPP'}.contains(method)) {
      if (destination is! String || destination.isEmpty) {
        throw AccountsCenterFailure(
          'contract',
          'A API não informou o destino do código de confirmação.',
        );
      }
      final sent = await _graphql('useTwoStepVerificationSendCodeMutation', {
        'challenge': method,
        'encryptedContext': context,
        'maskedContactPoint': destination,
      });
      final receipt = sent['xfb_two_step_verification_send_notification'];
      if (receipt is! Map || receipt['is_success'] != true) {
        throw AccountsCenterFailure(
          'verification',
          'O Instagram não confirmou o envio do código. Nenhum reenvio foi feito.',
        );
      }
      trace.last.addAll({'metodo_confirmacao': method, 'codigo_enviado': true});
    }
    _accessChallenge = Map<String, dynamic>.from(challenge);
    _accessRoot = data;
    return accessPrompt = AccountsCenterAccessPrompt(
      method as String,
      const {'EMAIL', 'SMS', 'WHATSAPP'}.contains(method)
          ? destination as String
          : '',
    );
  }

  Future<void> completeAccessVerification(String input) async {
    final prompt = accessPrompt,
        challenge = _accessChallenge,
        root = _accessRoot;
    if (prompt == null ||
        challenge == null ||
        root == null ||
        challenge['account_id']?.toString() != _accountId) {
      throw AccountsCenterFailure(
        'state',
        'Solicite novamente a confirmação de identidade desta conta.',
      );
    }
    var value = input;
    if (prompt.isPassword) {
      final key = root['public_key_and_id_for_encryption'];
      if (key is! Map || value.isEmpty) {
        throw AccountsCenterFailure(
          'verification',
          'Informe a senha desta conta para confirmar a identidade.',
        );
      }
      final time = _serverDate != null && _serverElapsed != null
          ? _serverDate!.add(_serverElapsed!.elapsed)
          : now();
      value = await encryptWebPassword(value, {
        'public_key': key['public_key'],
        'key_id': key['key_id'],
        'version': 5,
      }, timestamp: time.millisecondsSinceEpoch ~/ 1000);
    } else {
      value = value.replaceAll(RegExp(r'[\s-]+'), '');
      final format = prompt.method == 'TOTP'
          ? r'^[0-9]{6}$'
          : prompt.method == 'BACKUP_CODES'
          ? r'^[0-9]{8}$'
          : r'^[0-9]{6,8}$';
      if (!RegExp(format).hasMatch(value)) {
        throw AccountsCenterFailure(
          'verification',
          'Digite o código solicitado pelo Instagram. Nenhuma validação foi enviada.',
        );
      }
    }
    final verified = await _graphql('useTwoFactorLoginValidateCodeMutation', {
      'code': {'sensitive_string_value': value},
      'encryptedContext': challenge['encrypted_context'],
      'flow': 'SECURED_ACTION',
      'method': prompt.method,
      'maskedContactPoint': prompt.destination.isEmpty
          ? null
          : prompt.destination,
    });
    final receipt = verified['xfb_two_factor_login_validate_code'];
    if (receipt is! Map || receipt['is_code_valid'] != true) {
      trace.last['confirmacao_aceita'] = false;
      throw AccountsCenterFailure(
        'verification',
        'O Instagram não aceitou o código ou a senha. Confira a confirmação recebida.',
      );
    }
    trace.last.addAll({
      'confirmacao_aceita': true,
      'metodo_confirmacao': prompt.method,
    });
    _acceptedAccessActions.add(challenge['sensitive_action'] as String);
    accessPrompt = null;
    _accessChallenge = null;
    _accessRoot = null;
    _configuration = null;
    _sessionDigest = '';
  }

  Map<String, dynamic> _input(String mutationId) => {
    'actor_id': _actorId,
    'client_mutation_id': mutationId,
    'account_id': _accountId,
    'account_type': 'INSTAGRAM',
    'device_id': _deviceId,
    'fdid': _deviceId,
  };

  Future<void> prepareGeneration({bool resume = false}) async {
    if (resume && (_generationId.isEmpty || _generatedKeyId.isNotEmpty)) {
      throw AccountsCenterFailure(
        'state',
        'A geração recusada não tem um contexto válido para continuar.',
      );
    }
    final selected = await _graphql(
      'FXAccountsCenterTwoFactorSelectMethodDialogQuery',
      {
        'account_id': _accountId,
        'account_type': 'INSTAGRAM',
        'interface': 'IG_WEB',
      },
    );
    final node = _node(selected);
    if (!node.containsKey('two_factor_setup_requirement') ||
        node['two_factor_setup_requirement'] != null) {
      throw AccountsCenterFailure(
        'verification',
        'O Instagram pediu uma verificação antes de configurar o autenticador.',
      );
    }
    final sections = node['two_factor_sections_content_v2'];
    final primary = sections is Map ? sections['primary_methods'] : null;
    final methods = primary is Map ? primary['methods'] : null;
    if (methods is! List ||
        !methods.whereType<Map>().any(
          (m) => m['type'] == 'TOTP' && m['is_blocked'] == false,
        )) {
      throw AccountsCenterFailure(
        'verification',
        'O Instagram não disponibilizou o app autenticador para esta conta.',
      );
    }
    final dialog = _node(
      await _graphql('FXAccountsCenterTwoFactorTOTPQRCodeDialogQuery', {
        'account_type': 'INSTAGRAM',
        'device_id': _deviceId,
        'interface': 'IG_WEB',
        'user_id': _accountId,
      }),
    );
    final content = dialog['totp_content'];
    final instructions = content is Map ? content['instruction'] : null;
    if (instructions is! Map ||
        !const ['step_2_description', 'step_3_description'].every(
          (key) =>
              instructions[key] is String &&
              (instructions[key] as String).isNotEmpty,
        )) {
      throw AccountsCenterFailure(
        'contract',
        'A Central de Contas não confirmou a tela do app autenticador.',
      );
    }
    if (!resume) _generationId = _uuid();
    _generatedKeyId = '';
    _activationId = '';
    _activatedKeyId = '';
  }

  Future<AccountsCenterKey> generate() async {
    if (_generationId.isEmpty || _generatedKeyId.isNotEmpty) {
      throw AccountsCenterFailure(
        'state',
        'Esta geração de chave não está preparada.',
      );
    }
    final data = await _graphql(
      'useFXSettingsTwoFactorGenerateTOTPKeyMutation',
      {'input': _input(_generationId)},
    );
    final result = data['xfb_two_factor_generate_totp_key'];
    _checkMutation(result, _generationId);
    final key = (result as Map)['totp_key'];
    if (key is! Map ||
        key['key_text'] is! String ||
        _id(key['key_id']).isEmpty) {
      throw AccountsCenterFailure(
        'contract',
        'A API não forneceu a chave e seu identificador.',
      );
    }
    final normalized = normalizeAuthenticatorKey(key['key_text'] as String);
    if (normalized.length != 16) {
      throw AccountsCenterFailure(
        'contract',
        'A Central de Contas retornou uma chave fora do formato de 16 caracteres registrado no fluxo.',
      );
    }
    _generatedKeyId = _id(key['key_id']);
    trace.last.addAll({
      'chave_recebida': true,
      'tamanho_chave': normalized.length,
    });
    return AccountsCenterKey(normalized, _generatedKeyId);
  }

  Future<void> prepareConfirmation(String keyId) async {
    if (keyId.isEmpty || keyId != _generatedKeyId || hasActivationFor(keyId)) {
      throw AccountsCenterFailure(
        'state',
        'A chave não pertence à geração pendente desta conta.',
      );
    }
    _node(
      await _graphql('FXAccountsCenterTwoFactorConfirmCodeDialogQuery', {
        'interface': 'IG_WEB',
      }),
    );
    _activationId = _uuid();
  }

  Future<void> enable(String keyId, String code) async {
    if (keyId != _generatedKeyId ||
        _activationId.isEmpty ||
        !RegExp(r'^[0-9]{6}$').hasMatch(code) ||
        hasActivationFor(keyId)) {
      throw AccountsCenterFailure(
        'state',
        'Esta chave não está aguardando a confirmação do código.',
      );
    }
    final data = await _graphql('useFXSettingsTwoFactorEnableTOTPMutation', {
      'input': {..._input(_activationId), 'verification_code': code},
    });
    _checkMutation(data['xfb_two_factor_enable_totp'], _activationId);
    _activatedKeyId = keyId;
    _twoFactorEnabled = true;
  }

  void _checkMutation(Object? result, String mutationId) {
    if (result is Map && result['success'] == false) {
      throw AccountsCenterFailure(
        'rejected',
        'O Instagram recusou esta alteração do autenticador.',
        rejected: true,
      );
    }
    if (result is! Map ||
        result['success'] != true ||
        result['client_mutation_id'] != mutationId) {
      throw AccountsCenterFailure(
        'contract',
        'O servidor não confirmou a alteração enviada por esta sessão.',
      );
    }
    trace.last['sucesso_confirmado'] = true;
  }

  Future<void> completion(String keyId) async {
    if (!hasActivationFor(keyId)) {
      throw AccountsCenterFailure(
        'state',
        'A API ainda não confirmou a vinculação desta chave.',
      );
    }
    final node = _node(
      await _graphql('FXAccountsCenterTwoFactorOutroDialogQuery', {
        'account_id': _accountId,
        'account_type': 'INSTAGRAM',
        'interface': 'IG_WEB',
      }),
    );
    final content = node['totp_content'];
    if (content is! Map ||
        content['enabled_toast'] is! String ||
        (content['enabled_toast'] as String).isEmpty) {
      throw AccountsCenterFailure(
        'contract',
        'A ativação foi aceita, mas a etapa de conclusão não foi confirmada. Confira novamente a configuração.',
      );
    }
  }

  void close() {
    _accessChallenge = null;
    _accessRoot = null;
    accessPrompt = null;
    _acceptedAccessActions.clear();
    http.close();
  }
}

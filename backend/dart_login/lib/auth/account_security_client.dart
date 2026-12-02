part of 'login_client.dart';

enum AccountSecurityPhase {
  securityCode,
  verification,
  authenticator,
  provideKey,
  recovery,
  complete,
  blocked,
}

// Post-login security for an existing, authenticated account.
class AccountSecurityClient extends LoginClient {
  final AccountsCenterTwoFactor accountsCenter;
  final bool allowAdditionalAuthenticator;
  final bool requireRecoveryCodes;
  final bool autoConfirmNewAuthenticator;
  AccountSecurityClient({
    required super.crypto,
    required super.send,
    required super.templates,
    this.allowAdditionalAuthenticator = false,
    this.requireRecoveryCodes = false,
    this.autoConfirmNewAuthenticator = true,
    AccountsCenterTwoFactor? accountsCenter,
    super.onChange,
    super.onCheckpoint,
    super.clearCookies,
    super.pause,
    super.totpNow,
  }) : accountsCenter = accountsCenter ?? AccountsCenterTwoFactor() {
    this.accountsCenter.onServerDate = (date) {
      _totpServerTime = date;
      _totpServerElapsed = Stopwatch()..start();
    };
    message = 'Continue a configuração de segurança da conta conectada.';
  }

  factory AccountSecurityClient.forAuthenticatedAccount(
    LoginClient login, {
    void Function()? onChange,
    Future<void> Function()? onCheckpoint,
    bool autoConfirmNewAuthenticator = true,
    AccountsCenterTwoFactor? accountsCenter,
  }) {
    if (login.userId.isEmpty || login._session.isEmpty) {
      throw LoginFailure(
        'Entre em uma conta existente antes de configurar o 2FA.',
      );
    }
    final setup = AccountSecurityClient(
      crypto: login.crypto,
      send: login.send,
      templates: login.templates,
      allowAdditionalAuthenticator: false,
      requireRecoveryCodes: false,
      autoConfirmNewAuthenticator: autoConfirmNewAuthenticator,
      accountsCenter: accountsCenter,
      totpNow: login.totpNow,
      pause: login.pause,
      onChange: onChange,
      onCheckpoint: onCheckpoint,
    );
    setup.restore(login.snapshot());
    setup._identity = Map<String, String>.from(login._identity);
    setup._pigeon = login._pigeon;
    setup.adoptAuthenticatorClock(login);
    setup._providedLoginKey = login.authenticatedAuthenticatorKey;
    return setup;
  }
  AccountSecurityPhase phase = AccountSecurityPhase.recovery;
  AccountsCenterAccessPrompt? get accessVerification =>
      accountsCenter.accessPrompt;
  bool _continueActivationAfterAccess = false;
  bool identityConfirmed = false;
  String expectedId = '', checkpointUrl = '';
  String _centralAccountId = '';
  bool _usingCentralSession = false;
  bool get authenticatorFromAccountsCenter =>
      _keyGeneration == 'accounts_center_har_v1';
  String _seed = '',
      _seedId = '',
      _seedContext = '',
      _issuedSeedDigest = '',
      _keyGeneration = '',
      _setupState = 'none',
      _recoveryState = 'none';
  List<String> _backupCodes = [];
  bool twoFactorConfirmed = false;
  bool _addingAuthenticator = false;
  bool _savedKeyConfirmed = false;
  String? _providedLoginKey;
  String _keySource = '', _keyConfirmation = '';
  bool _locallyCheckedKey = false;
  bool _bindRequestedByUser = false;
  String _inputKeyRedaction = '';
  Map<String, dynamic> _keyLoginDiagnostic = {};
  Map<String, dynamic> _activationTiming = {};
  bool _activationAccessDenied = false;
  Map<String, dynamic> _lastFailure = {};
  static const _failureRoutes = {
    '/api/v1/accounts/current_user/?edit=true',
    '/api/v1/accounts/account_security_info/',
    '/api/v1/accounts/generate_two_factor_totp_key/',
    '/api/v1/accounts/enable_totp_two_factor/',
    '/api/v1/two_factor/add_key_totp_two_factor/',
    '/api/v1/accounts/regen_backup_codes/',
    '/api/graphql/',
  };
  static const _providerErrorTypes = {
    'invalid_verification_code',
    'invalid_two_factor_authentication_code',
    'invalid_totp_code',
    'invalid_2fa_code',
    'invalid_two_factor_code',
    'invalid_security_code',
    'invalid_code',
    'incorrect_code',
    'two_factor_code_invalid',
    'two_factor_code_expired',
    'verification_code_expired',
    'csrf_failed',
    'login_required',
    'checkpoint_required',
    'rate_limit_error',
    'feedback_required',
    'invalid_totp_seed',
    'invalid_parameter',
    'http_403_sem_json',
    'accounts_center',
  };
  static String _providerErrorType(Object? value) {
    final code = value is String ? value.trim().toLowerCase() : '';
    return _providerErrorTypes.contains(code) ? code : 'outro';
  }

  static Map<String, dynamic> _readFailure(Object? value) {
    if (value is! Map || !_failureRoutes.contains(value['rota'])) return {};
    final status = value['http'];
    return {
      'rota': value['rota'],
      'http': status is int && status >= 100 && status <= 599 ? status : null,
      'tipo': _providerErrorType(value['tipo']),
      'estado_chave':
          const {
            'none',
            'seed_sent',
            'seed_uncertain',
            'seed_reauth',
            'key_ready',
            'activation_sent',
            'activation_uncertain',
            'activation_rejected',
            'activation_confirmed',
            'active',
          }.contains(value['estado_chave'])
          ? value['estado_chave']
          : 'desconhecido',
      'relogio': value['relogio'] == 'servidor' ? 'servidor' : 'dispositivo',
      'codigo_recalculado': value['codigo_recalculado'] == true,
    };
  }

  String get failureSummary => _lastFailure.isEmpty
      ? ''
      : [
          'Rota: ${_lastFailure['rota']}',
          if (_lastFailure['http'] != null)
            'HTTP ${_lastFailure['http']} · ${_lastFailure['tipo']}',
          'Estado da chave: ${_lastFailure['estado_chave']}',
        ].join('\n');
  bool _securityLoginAvailable = false;
  Map<String, dynamic> _securityRequest = {};
  final List<Map<String, dynamic>> _securityResponses = [];
  Map<String, dynamic> _sessionValidation = {};
  bool get canReauthenticateSecurity => _securityLoginAvailable;
  String get authenticatorKey => _seed;
  String get formattedKey =>
      RegExp(r'.{1,4}').allMatches(_seed).map((m) => m.group(0)!).join(' ');
  List<String> get backupCodes => List.unmodifiable(_backupCodes);
  bool get canResumeSecurity =>
      identityConfirmed &&
      !['seed_sent', 'seed_uncertain'].contains(_setupState);
  bool get needsActivationReview =>
      ['activation_sent', 'activation_uncertain'].contains(_setupState);
  bool get hasStoredSession => userId.isNotEmpty && _session.isNotEmpty;
  bool get keyCheckedLocally => _locallyCheckedKey;
  bool get activationAccessDenied => _activationAccessDenied;
  String _seedDigest(String value) =>
      sha256.convert(utf8.encode(normalizeAuthenticatorKey(value))).toString();
  bool? get keyMatchesIssuedSeed {
    if (_issuedSeedDigest.isEmpty) return null;
    try {
      return _seedDigest(_seed) == _issuedSeedDigest;
    } on FormatException {
      return false;
    }
  }

  String _currentSeedContext() {
    if (expectedId.isEmpty ||
        _session.isEmpty ||
        (_identity['uuid'] ?? '').isEmpty ||
        (_identity['android'] ?? '').isEmpty)
      return '';
    return sha256
        .convert(
          utf8.encode(
            jsonEncode({
              'schema': 1,
              'account': expectedId,
              'session': _session,
              'uuid': _identity['uuid'],
              'android': _identity['android'],
              if (authenticatorFromAccountsCenter)
                'accounts_center': accountsCenter.bindingContext,
            }),
          ),
        )
        .toString();
  }

  bool get pendingKeyNeedsRefresh =>
      !_savedKeyConfirmed &&
      _seed.isNotEmpty &&
      const {'key_ready', 'activation_rejected'}.contains(_setupState) &&
      (!authenticatorFromAccountsCenter ||
          _seedContext.isEmpty ||
          _identity.isNotEmpty && _seedContext != _currentSeedContext() ||
          keyMatchesIssuedSeed == false);
  void _discardPendingKey() {
    accountsCenter.discardEnrollment();
    _seed = '';
    _seedId = '';
    _seedContext = '';
    _issuedSeedDigest = '';
    _activationAccessDenied = false;
    _setupState = 'none';
    _savedKeyConfirmed = false;
    twoFactorConfirmed = false;
    _locallyCheckedKey = false;
    _keySource = '';
    _keyConfirmation = '';
    _keyGeneration = '';
  }

  Map<String, dynamic> securitySnapshot() => {
    'schema': 1,
    'user_id': expectedId,
    'username': username,
    'state': _setupState,
    'confirmed':
        !_locallyCheckedKey &&
        (twoFactorConfirmed || (_savedKeyConfirmed && _setupState == 'active')),
    if (_keySource.isNotEmpty) 'key_source': _keySource,
    if (_keyConfirmation.isNotEmpty) 'key_confirmation': _keyConfirmation,
    'local_code_checked': _locallyCheckedKey,
    'explicit_server_binding': _bindRequestedByUser,
    'adding_authenticator': _addingAuthenticator,
    if (_keyGeneration.isNotEmpty) 'key_generation': _keyGeneration,
    if (_seed.isNotEmpty) 'totp_seed': _seed,
    if (_seedId.isNotEmpty) 'totp_seed_id': _seedId,
    if (_seedContext.isNotEmpty) 'generation_context': _seedContext,
    if (_issuedSeedDigest.isNotEmpty) 'issued_seed_digest': _issuedSeedDigest,
    if (authenticatorFromAccountsCenter)
      'accounts_center': accountsCenter.securityState(),
    'activation_access_denied': _activationAccessDenied,
    'recovery_state': _recoveryState,
    if (_backupCodes.isNotEmpty)
      'backup_codes': List<String>.from(_backupCodes),
  };
  void restoreSecurity(Map<String, dynamic> value) {
    if (expectedId.isEmpty || value['user_id']?.toString() != expectedId)
      return;
    _setupState = value['state']?.toString() ?? 'none';
    _seed = value['totp_seed']?.toString() ?? '';
    _seedId = value['totp_seed_id']?.toString() ?? '';
    final digest = value['issued_seed_digest'];
    _issuedSeedDigest =
        digest is String && RegExp(r'^[a-f0-9]{64}$').hasMatch(digest)
        ? digest
        : '';
    _activationAccessDenied = value['activation_access_denied'] == true;
    final context = value['generation_context'];
    _seedContext =
        context is String && RegExp(r'^[a-f0-9]{64}$').hasMatch(context)
        ? context
        : '';
    _addingAuthenticator = value['adding_authenticator'] == true;
    _keyGeneration = value['key_generation']?.toString() ?? '';
    if (authenticatorFromAccountsCenter) {
      accountsCenter.restoreSecurity(
        value['accounts_center'],
        userId: expectedId,
      );
    }
    _savedKeyConfirmed = value['confirmed'] == true && _seed.isNotEmpty;
    _keySource = value['key_source']?.toString() ?? '';
    _keyConfirmation = value['key_confirmation']?.toString() ?? '';
    _locallyCheckedKey = value['local_code_checked'] == true;
    _bindRequestedByUser = value['explicit_server_binding'] == true;
    if (_seed.isNotEmpty) {
      try {
        final decoded = decodeTotpSecret(_seed);
        decoded.fillRange(0, decoded.length, 0);
      } on FormatException {
        // An account identifier or an AES key is not an authenticator seed.
        // Keep it out of TOTP and let the user supply the account's real key.
        _seed = '';
        _seedId = '';
        _seedContext = '';
        _issuedSeedDigest = '';
        _setupState = 'none';
        _savedKeyConfirmed = false;
        _keyGeneration = '';
        _keySource = '';
        _keyConfirmation = '';
        _locallyCheckedKey = false;
        _bindRequestedByUser = false;
      }
    }
    _recoveryState = value['recovery_state']?.toString() ?? 'none';
    if (value['backup_codes'] is List)
      _backupCodes = _normalizeCodes(value['backup_codes']);
    twoFactorConfirmed = false;
  }

  @override
  Map<String, dynamic> snapshot() => {
    ...super.snapshot(),
    'security_setup': {
      'schema': 1,
      'phase': phase.name,
      'expected_id': expectedId,
      if (_lastFailure.isNotEmpty) 'ultima_falha': _lastFailure,
    },
  };
  @override
  void restore(Map<String, dynamic> data) {
    super.restore(data);
    final saved = data['security_setup'];
    expectedId = userId;
    if (saved is Map && saved['schema'] == 1) {
      if (saved['expected_id']?.toString() != expectedId) {
        throw LoginFailure(
          'A configuração de segurança pertence a outra conta.',
        );
      }
      _lastFailure = _readFailure(saved['ultima_falha']);
    }
    phase = AccountSecurityPhase.recovery;
    identityConfirmed = false;
    twoFactorConfirmed = false;
    message = 'Confira a sessão da conta conectada para continuar o 2FA.';
  }

  @override
  Map<String, dynamic> diagnostic() => {
    ...super.diagnostic(),
    'revisao': 'flutter-login-seguranca-sem-cadastro',
    'central_contas_2fa': accountsCenter.diagnostic(),
    'transporte': _usingCentralSession
        ? accountsCenter.http.transportName
        : 'dart-http2',
    'protocolo_exigido': _usingCentralSession ? 'http/1.1' : 'h2',
    'tls_minima': _usingCentralSession
        ? accountsCenter.http.tlsDescription
        : '1.3',
    'etapa_atual': _usingCentralSession
        ? accountsCenter.lastOperation
        : lastStep,
    'rota_atual': lastRoute.isNotEmpty ? lastRoute : _lastFailure['rota'] ?? '',
    'etapas': _usingCentralSession
        ? accountsCenter.trace
              .map((row) => Map<String, dynamic>.from(row))
              .toList()
        : requestTrace,
    'seguranca': {
      'estado': phase.name,
      'sessao_validada': identityConfirmed,
      if (_sessionValidation.isNotEmpty) 'validacao_sessao': _sessionValidation,
      'reautenticacao_disponivel': _securityLoginAvailable,
      if (_securityRequest.isNotEmpty) 'requisicao_seguranca': _securityRequest,
      if (_securityResponses.isNotEmpty)
        'retornos_seguranca': _securityResponses,
      'autenticador': _setupState,
      'geracao_chave': _keyGeneration,
      'autenticador_confirmado': twoFactorConfirmed,
      'chave_integral_confere_com_api': keyMatchesIssuedSeed,
      'tamanho_chave_base32': _seed.length,
      'algoritmo_totp': 'SHA1',
      'digitos_totp': 6,
      'periodo_totp_segundos': 30,
      'ativacao_recusada_sem_json': _activationAccessDenied,
      'ativacao_automatica_chave_nova': autoConfirmNewAuthenticator,
      'contexto_geracao_presente': _seedContext.isNotEmpty,
      'contexto_geracao_confere':
          _seedContext.isNotEmpty && _seedContext == _currentSeedContext(),
      'chave_pendente_precisa_atualizar': pendingKeyNeedsRefresh,
      if (_lastFailure.isNotEmpty) 'ultima_falha': _lastFailure,
      if (_activationTiming.isNotEmpty) 'envio_totp': _activationTiming,
      'origem_chave':
          const {
            'instagram_api',
            'accounts_center',
            'login_totp',
            'provided_after_login',
          }.contains(_keySource)
          ? _keySource
          : 'registro_anterior',
      'confirmacao_chave':
          const {
            'pending_activation',
            'login_totp',
            'local_code',
            'instagram_activation',
            'accounts_center_activation',
            'previously_saved',
          }.contains(_keyConfirmation)
          ? _keyConfirmation
          : 'registro_anterior',
      'codigos_recuperacao': _recoveryState,
      'quantidade_codigos': _backupCodes.length,
      if (_keyLoginDiagnostic.isNotEmpty)
        'validacao_chave_por_login': _keyLoginDiagnostic,
    },
  };
  Future<void> _securityAction(Future<void> Function() action) async {
    if (_busy) return;
    if (retrySeconds > 0) {
      message = 'Aguarde $retrySeconds segundos, conforme o servidor.';
      _notify();
      return;
    }
    _busy = true;
    failureKind = '';
    _lastFailure = {};
    _activationTiming = {};
    lastRoute = '';
    _lastReply = null;
    _notify();
    try {
      await action();
    } catch (caught) {
      Object error = caught;
      if (error is AccountsCenterReauthRequired) {
        try {
          _continueActivationAfterAccess = _setupState == 'activation_rejected';
          final prompt = await accountsCenter.beginAccessVerification(error);
          lastStep = accountsCenter.lastOperation;
          lastRoute = accountsCenter.lastPath;
          _lastFailure = {};
          failureKind = '';
          stage = LoginStage.success;
          _phase(
            AccountSecurityPhase.securityCode,
            prompt.isPassword
                ? 'Confirme a senha desta conta para liberar a chave do autenticador.'
                : 'Confirme sua identidade com o código solicitado pelo Instagram. A chave será mostrada depois da confirmação.',
          );
          return;
        } catch (verificationFailure) {
          error = verificationFailure;
        }
      }
      final reply = _lastReply;
      _lastFailure = _readFailure({
        'rota': lastRoute,
        'http': error is AccountsCenterFailure
            ? accountsCenter.lastHttp
            : reply?.status,
        'tipo': error is AccountsCenterFailure
            ? 'accounts_center'
            : reply?.status == 403 && reply?.isJsonObject == false
            ? 'http_403_sem_json'
            : reply?.data['error_type'],
        'estado_chave': _setupState,
        'relogio': _totpServerTime == null ? 'dispositivo' : 'servidor',
        'codigo_recalculado': _activationTiming['recalculado_antes_envio'],
      });
      if (_hasCheckpoint(reply?.data)) {
        checkpointUrl = _checkpointPage(reply!.data);
        phase = AccountSecurityPhase.verification;
        message = 'O Instagram pediu uma verificação. Conclua-a pessoalmente na WebView e confira a sessão.';
      } else {
        if (![
          AccountSecurityPhase.securityCode,
          AccountSecurityPhase.authenticator,
          AccountSecurityPhase.provideKey,
          AccountSecurityPhase.recovery,
        ].contains(phase)) {
          phase = AccountSecurityPhase.blocked;
        }
        message = error is LoginFailure
            ? error.message
            : error is AccountsCenterFailure
            ? error.message
            : error is WebSessionFailure
            ? error.message
            : error is TransportFailure
            ? error.message
            : 'Esta etapa não foi concluída. Nenhuma chamada foi repetida. Confira o diagnóstico e o estado da conta antes de continuar.';
      }
      if (error is AccountsCenterFailure && accountsCenter.retryAt != null) {
        retryAt = accountsCenter.retryAt;
      }
      failureKind = error is AccountsCenterFailure
          ? 'accounts_center_${error.kind}'
          : error is WebSessionFailure
          ? (error.code == null ? 'fluxo_web' : 'graphql_${error.code}')
          : error is LoginFailure
          ? (failureKind.isEmpty ? 'fluxo_seguranca' : failureKind)
          : error is TimeoutException
          ? 'timeout'
          : error is SocketException
          ? 'conexao'
          : 'fluxo_interrompido';
      stage = LoginStage.failed;
    } finally {
      try {
        await _checkpoint();
      } catch (_) {
        phase = AccountSecurityPhase.blocked;
        message = 'Não foi possível salvar os dados protegidos. Nenhum envio adicional foi feito.';
      }
      _busy = false;
      _notify();
    }
  }

  void _phase(AccountSecurityPhase next, String text) {
    phase = next;
    message = text;
    _notify();
  }

  void closeAccountsCenter() => accountsCenter.close();

  Future<void> _validateAccount() async {
    identityConfirmed = false;
    twoFactorConfirmed = false;
    _centralAccountId = '';
    _sessionValidation = {};
    _usingCentralSession = true;
    _lastReply = null;
    if (expectedId.isEmpty || _session.isEmpty || userId != expectedId) {
      _securityLoginAvailable = expectedId.isNotEmpty;
      throw LoginFailure(
        'É necessária a sessão Web da mesma conta para continuar o 2FA.',
      );
    }
    _identity = _identity.isEmpty ? await crypto.identity() : _identity;
    try {
      final user = await accountsCenter.validateAccountSession(
        userId: expectedId,
        username: username,
        session: _session,
        csrf: _csrf,
        mid: _mid,
      );
      final returnedName = user['username'] as String;
      username = returnedName;
      _centralAccountId = user['fbid_v2'] as String;
      identityConfirmed = true;
      _securityLoginAvailable = false;
      checkpointUrl = '';
      _sessionValidation = {
        'modo': 'conta_existente',
        'origem': user['validation_source'],
        'host': accountsCenter.lastHost,
        'http': accountsCenter.lastHttp,
        'id_confere': true,
        'usuario_confere': user['username_verified'] == true,
      };
      await _checkpoint();
    } catch (error) {
      _sessionValidation = {
        'modo': 'conta_existente',
        'origem': 'sessao_web',
        'host': accountsCenter.lastHost,
        'http': accountsCenter.lastHttp,
        'id_confere': false,
        'usuario_confere': false,
      };
      if (error is AccountsCenterFailure &&
          const {
            'authentication',
            'http',
            'ajax',
            'identity',
            'configuration',
          }.contains(error.kind)) {
        _securityLoginAvailable = true;
      }
      phase = AccountSecurityPhase.recovery;
      rethrow;
    } finally {
      lastRoute = accountsCenter.lastPath;
      lastStep = accountsCenter.lastOperation;
    }
  }

  Map<String, dynamic> _safeServerResult(Map<String, dynamic> data) {
    final secrets = [
      _auth,
      _session,
      _csrf,
      _mid,
      userId,
      expectedId,
      username,
      _seed,
      formattedKey,
      _seedId,
      _providedLoginKey ?? '',
      _inputKeyRedaction,
      ..._backupCodes,
      if (data['totp_seed'] is String) data['totp_seed'] as String,
      if (data['backup_codes'] is List)
        ...(data['backup_codes'] as List).map((value) => value.toString()),
    ];
    return {
      'status_servidor': switch (data['status']) {
        'ok' => 'ok',
        'fail' => 'fail',
        null => 'ausente',
        _ => 'outro',
      },
      for (final key in ['error_type', 'message'])
        if (data[key] is String)
          key: key == 'error_type' && _providerErrorType(data[key]) != 'outro'
              ? _providerErrorType(data[key])
              : redactWebText(data[key] as String, secrets),
    };
  }

  Future<void> resumeSecurity() => _securityAction(() async {
    await _validateAccount();
    await _prepareAuthenticator();
  });
  Future<void> submitAccessVerification(String value) =>
      _securityAction(() async {
        if (phase != AccountSecurityPhase.securityCode ||
            accessVerification == null) {
          throw LoginFailure(
            'Esta conta não está aguardando uma confirmação de identidade.',
          );
        }
        await _central(() => accountsCenter.completeAccessVerification(value));
        final activate = _continueActivationAfterAccess;
        _continueActivationAfterAccess = false;
        stage = LoginStage.success;
        _phase(
          AccountSecurityPhase.recovery,
          'Identidade confirmada. Obtendo a chave desta conta…',
        );
        await _validateAccount();
        await _prepareAuthenticator(confirmPending: activate);
      });
  Future<void> retainProvidedAuthenticatorKey(String input, {String? code}) =>
      _securityAction(() => _retainProvidedAuthenticatorKey(input));

  Future<void> _retainProvidedAuthenticatorKey(String input) async {
    late String normalized;
    try {
      normalized = normalizeAuthenticatorKey(input);
    } on FormatException {
      throw LoginFailure(
        'Informe a chave completa do app autenticador. Um identificador da conta não pode ser usado como chave TOTP.',
      );
    }
    _inputKeyRedaction = normalized;
    try {
      await _validateAccount();
      await _openAccountsCenter(refreshStatus: true);
      if (accountsCenter.twoFactorEnabled != true) {
        throw LoginFailure(
          'O servidor não confirmou um autenticador ativo. Continue a configuração de uma nova chave fornecida pelo Instagram.',
        );
      }
      final usedInLogin =
          _providedLoginKey != null &&
          normalizeAuthenticatorKey(_providedLoginKey!) == normalized;
      if (!usedInLogin) {
        _phase(
          AccountSecurityPhase.provideKey,
          'Esta chave precisa ser aceita pelo Instagram em um login, ou uma nova chave precisa ser vinculada pela API. Uma conferência local não comprova o vínculo.',
        );
        throw LoginFailure(message);
      }
      _seed = normalized;
      _seedId = '';
      _seedContext = '';
      _issuedSeedDigest = '';
      _addingAuthenticator = false;
      _keyGeneration = 'provided_login_v1';
      _keySource = 'login_totp';
      _keyConfirmation = 'login_totp';
      _locallyCheckedKey = false;
      _savedKeyConfirmed = true;
      _bindRequestedByUser = false;
      _setupState = 'active';
      await _verifyAuthenticatorAndCodes();
      message = 'O Instagram aceitou o código desta chave no login. Chave vinculada à conta e salva.';
    } finally {
      _inputKeyRedaction = '';
    }
  }

  Future<void> validateProvidedKeyByLogin(
    String key,
    String password, {
    required SendRequest verificationSend,
  }) => _securityAction(() async {
    late String normalized;
    try {
      normalized = normalizeAuthenticatorKey(key);
    } on FormatException {
      throw LoginFailure('Informe a chave Base32 completa do autenticador.');
    }
    if (password.isEmpty)
      throw LoginFailure(
        'Informe a senha desta conta para validar a chave no Instagram.',
      );
    final originalOwner = _owner;
    final boundId = expectedId;
    final verifier = LoginClient(
      crypto: crypto,
      send: verificationSend,
      templates: templates,
      authenticatorOnly: true,
      pause: pause,
      totpNow: totpNow,
    );
    _inputKeyRedaction = normalized;
    try {
      await verifier.login(username, password);
      if (verifier.stage == LoginStage.code &&
          verifier.acceptsAuthenticatorSecret)
        await verifier.submitCode(normalized);
      _keyLoginDiagnostic = verifier.diagnostic();
      if (verifier.stage != LoginStage.success ||
          verifier.userId != boundId ||
          verifier.authenticatedAuthenticatorKey == null ||
          normalizeAuthenticatorKey(verifier.authenticatedAuthenticatorKey!) !=
              normalized) {
        throw LoginFailure(
          'O Instagram não confirmou esta chave por código TOTP. A chave não foi marcada como vinculada. Você pode vincular uma nova chave pela configuração da conta.',
        );
      }
      super.restore({...verifier.snapshot(), 'owner': originalOwner});
      username = verifier.username;
      _identity = Map<String, String>.from(verifier._identity);
      _pigeon = verifier._pigeon;
      adoptAuthenticatorClock(verifier);
      _providedLoginKey = normalized;
      await _checkpoint();
      await _retainProvidedAuthenticatorKey(normalized);
    } finally {
      verifier._acceptedAuthenticatorKey = null;
      _inputKeyRedaction = '';
    }
  });

  Future<void> requestNewAuthenticatorBinding() => _securityAction(() async {
    await _validateAccount();
    if ([
      'seed_sent',
      'seed_uncertain',
      'activation_sent',
      'activation_uncertain',
    ].contains(_setupState)) {
      throw LoginFailure(
        'Uma configuração anterior está sem confirmação. Confira essa tentativa antes de solicitar outra chave.',
      );
    }
    _bindRequestedByUser = true;
    _discardPendingKey();
    await _checkpoint();
    await _prepareAuthenticator();
  });
  Future<T> _central<T>(Future<T> Function() action) async {
    if (!identityConfirmed || userId != expectedId || _session.isEmpty) {
      throw LoginFailure(
        'A operação de 2FA exige a sessão validada desta conta.',
      );
    }
    _lastReply = null;
    lastRoute = '/api/graphql/';
    try {
      return await action();
    } on AccountsCenterFailure catch (error) {
      if (error.kind == 'authentication') _securityLoginAvailable = true;
      rethrow;
    } finally {
      lastStep = accountsCenter.lastOperation;
      lastRoute = accountsCenter.lastPath;
    }
  }

  Future<void> _openAccountsCenter({bool refreshStatus = false}) => _central(
    () => accountsCenter.open(
      userId: expectedId,
      accountId: _centralAccountId,
      session: _session,
      csrf: _csrf,
      mid: _mid,
      refreshStatus: refreshStatus,
    ),
  );

  Future<Map<String, dynamic>> _security(
    String route, [
    Map<String, dynamic> params = const {},
  ]) async {
    const allowed = {'accounts/regen_backup_codes/'};
    if (!allowed.contains(route) ||
        !identityConfirmed ||
        userId != expectedId ||
        _session.isEmpty)
      throw LoginFailure(
        'A operação de segurança exige a conta conectada e validada.',
      );
    // Keep the authenticated CSRF header, form payload and
    // cookie jar on the same token when crossing into the security API.
    final csrf = _csrf;
    // Native status and optional recovery-code reads remain available for
    // existing keys. New keys are generated and enabled in Accounts Center.
    final signed = route == 'accounts/regen_backup_codes/';
    _securityRequest = {
      'rota': route,
      'metodo': 'POST',
      'formato': signed ? 'signed_body' : 'formulario',
      'csrf_no_cabecalho': csrf.isNotEmpty,
      'csrf_no_corpo': csrf.isNotEmpty,
      'id_no_corpo': signed && userId.isNotEmpty,
    };
    late WireReply reply;
    try {
      reply = await _request(
        route,
        {
          for (final entry in params.entries) entry.key: entry.value.toString(),
          '_uuid': _identity['uuid']!,
          'device_id': _identity['android']!,
          if (signed) '_uid': userId,
          if (csrf.isNotEmpty) '_csrftoken': csrf,
        },
        signed: signed,
        extra: {if (csrf.isNotEmpty) 'X-CSRFToken': csrf},
      );
    } catch (_) {
      final failed = _lastReply;
      if (failed != null) {
        _recordSecurityResponse(route, failed);
        _securityRequest['http'] = failed.status;
        // Record fixed categories only: never copy response text or secrets.
        _securityRequest['csrf_recusado'] =
            failed.data['error_type'] == 'csrf_failed' ||
            failed.data['message'] == 'CSRF token missing or incorrect.';
        _securityRequest['login_exigido'] = _loginRequired(failed);
        if (!_hasCheckpoint(failed.data) &&
            (failed.status == 401 || _loginRequired(failed))) {
          _securityLoginAvailable = true;
        }
      }
      rethrow;
    }
    _recordSecurityResponse(route, reply);
    _securityRequest['http'] = reply.status;
    if (reply.data['status'] != 'ok' || userId != expectedId)
      throw LoginFailure('O Instagram não confirmou esta etapa de segurança.');
    _securityLoginAvailable = false;
    return reply.data;
  }

  void _recordSecurityResponse(String route, WireReply reply) {
    final seeds = reply.data['totp_seeds'];
    _securityResponses.add({
      'operacao': route,
      'formato': _securityRequest['formato'],
      'http': reply.status,
      'json': reply.isJsonObject,
      'tipo_resposta': reply.isJsonObject
          ? 'json'
          : (reply.transportInfo['content_type'] ??
                    reply.headers['content-type'] ??
                    '')
                .toLowerCase()
                .contains('text/html')
          ? 'html'
          : 'outro',
      ..._safeServerResult(reply.data),
      'totp_ativo': _totpState(reply.data),
      'lista_chaves_presente': seeds is List,
      if (seeds is List) 'quantidade_chaves': seeds.length,
      'chave_salva_confere': _matchesSavedSeed(reply.data),
      'chave_retornada': reply.data['totp_seed'] is String,
      if (reply.data['totp_seed'] is String)
        'tamanho_chave_retornada': (reply.data['totp_seed'] as String)
            .replaceAll(RegExp(r'[\s=-]'), '')
            .length,
      'id_chave_retornado': reply.data['totp_seed_id'] != null,
      'codigos_presentes':
          reply.data['backup_codes'] is List &&
          (reply.data['backup_codes'] as List).isNotEmpty,
    });
    if (_securityResponses.length > 12) _securityResponses.removeAt(0);
  }

  bool? _totpState(Map data) {
    final flags = [
      data['is_totp_two_factor_enabled'],
      data['totp_two_factor_on'],
    ].whereType<bool>().toSet();
    return flags.length == 1 ? flags.single : null;
  }

  bool get _savedCentralBindingConfirmed =>
      authenticatorFromAccountsCenter &&
      _seed.isNotEmpty &&
      keyMatchesIssuedSeed == true &&
      accountsCenter.hasActivationFor(_seedId);

  bool _matchesSavedSeed(Map data) => authenticatorFromAccountsCenter
      ? _seed.isNotEmpty &&
            keyMatchesIssuedSeed == true &&
            accountsCenter.hasActivationFor(_seedId) &&
            _totpState(data) == true
      : _seed.isNotEmpty &&
            _seedId.isNotEmpty &&
            data['totp_seeds'] is List &&
            (data['totp_seeds'] as List).whereType<Map>().any(
              (e) => e['totp_seed_id']?.toString() == _seedId,
            );
  bool get _refused =>
      _lastReply != null &&
      const {200, 400, 401, 403, 404, 405, 422}.contains(_lastReply!.status) &&
      (_lastReply!.data['status'] == 'fail' ||
          _lastReply!.status == 400 &&
              _lastReply!.data['error_type'] == 'invalid_verification_code') &&
      !_hasCheckpoint(_lastReply!.data);
  List<String> _normalizeCodes(Object? raw) {
    if (raw is! List || raw.isEmpty || raw.length > 20)
      throw LoginFailure(
        'A resposta não forneceu uma lista válida de códigos de recuperação.',
      );
    final codes = <String>[];
    for (final value in raw) {
      if (value is! String && value is! int)
        throw LoginFailure('Formato de código de recuperação não reconhecido.');
      final code = value.toString().replaceAll(RegExp(r'[\s-]'), '');
      if (!RegExp(r'^[0-9]{8}$').hasMatch(code) || codes.contains(code))
        throw LoginFailure(
          'O servidor retornou códigos de recuperação inválidos ou repetidos.',
        );
      codes.add(code);
    }
    return codes;
  }

  Future<void> _prepareAuthenticator({bool confirmPending = false}) async {
    var generatedNow = false;
    _phase(
      AccountSecurityPhase.recovery,
      'Consultando a segurança desta conta…',
    );
    await _openAccountsCenter(refreshStatus: true);
    final active = accountsCenter.twoFactorEnabled;
    if (active == null) {
      throw LoginFailure(
        'A consulta não informou se o autenticador está ativo. Confira o diagnóstico antes de continuar.',
      );
    }
    if (active &&
        _providedLoginKey != null &&
        !_bindRequestedByUser &&
        !_savedKeyConfirmed) {
      await _retainProvidedAuthenticatorKey(_providedLoginKey!);
      return;
    }
    if (!active && _setupState == 'active' && _savedKeyConfirmed) {
      // The server has confirmed that this previously-bound authenticator is
      // now off. A new setup uses a newly-issued seed, never the retired one.
      _discardPendingKey();
      await _checkpoint();
    }
    if (pendingKeyNeedsRefresh &&
        (!active || _addingAuthenticator && _bindRequestedByUser)) {
      // A secret generated before a new credential login is not assumed to
      // remain the server's pending secret. Replace only unconfirmed ready or
      // explicitly refused keys, after checking account security. Uncertain
      // writes and confirmed authenticators never enter this branch.
      _discardPendingKey();
      await _checkpoint();
    }
    if (_setupState == 'none' &&
        active &&
        !allowAdditionalAuthenticator &&
        !_bindRequestedByUser) {
      _phase(
        AccountSecurityPhase.provideKey,
        'A conta já tem uma verificação em duas etapas. Valide sua chave atual ou escolha vincular um app autenticador.',
      );
      return;
    }
    if (active &&
        !allowAdditionalAuthenticator &&
        !_bindRequestedByUser &&
        _addingAuthenticator &&
        !_savedKeyConfirmed) {
      _phase(
        AccountSecurityPhase.provideKey,
        'Há uma chave adicional pendente. Ela não será ativada automaticamente. Informe a chave que você já usa nesta conta.',
      );
      return;
    }
    if (['seed_sent', 'seed_uncertain'].contains(_setupState)) {
      throw LoginFailure(
        'Uma alteração anterior ficou sem confirmação. Confira a configuração no Instagram; a ativação não será reenviada.',
      );
    }
    if (needsActivationReview) {
      if (active && _savedCentralBindingConfirmed) {
        await _verifyAuthenticatorAndCodes();
        return;
      }
      if (active == _addingAuthenticator &&
          _seed.isNotEmpty &&
          authenticatorFromAccountsCenter) {
        if (autoConfirmNewAuthenticator && !confirmPending) {
          throw LoginFailure(
            _activationAccessDenied
                ? 'O 2FA ainda não foi confirmado após a recusa HTTP 403. A consulta não repetiu a ativação nem trocou a chave. Confira a segurança desta conta no Instagram.'
                : 'A ativação anterior ficou sem resposta conclusiva. Confira o estado no Instagram; o aplicativo não repetirá nem trocará a chave automaticamente.',
          );
        }
        // A fresh confirmation is offered after checking the pending key
        // against the account's current state. The previous POST is not replayed.
        _setupState = 'key_ready';
        await _checkpoint();
        _phase(
          AccountSecurityPhase.authenticator,
          'A chave foi preservada. Use a ativação automática para enviar um código atual desta chave.',
        );
        if (confirmPending) await _confirmAuthenticator(null);
        return;
      }
      throw LoginFailure(
        'A consulta não confirmou que a chave salva é a chave ativa. Confira o autenticador no Instagram antes de continuar.',
      );
    }
    if (_setupState == 'none' || _setupState == 'seed_reauth') {
      // HAR: select TOTP, load its screen, then generate a server-issued key.
      // These read operations precede the durable mutation intent.
      await _openAccountsCenter();
      final continuing = _setupState == 'seed_reauth';
      if (continuing && active != _addingAuthenticator) {
        throw LoginFailure(
          'A configuração de segurança mudou desde a geração recusada. Confira esta conta antes de continuar.',
        );
      }
      await _central(
        () => accountsCenter.prepareGeneration(resume: continuing),
      );
      _savedKeyConfirmed = false;
      _addingAuthenticator = active;
      _keyGeneration = 'accounts_center_har_v1';
      _keySource = 'accounts_center';
      _keyConfirmation = 'pending_activation';
      _locallyCheckedKey = false;
      _setupState = 'seed_sent';
      await _checkpoint();
      try {
        final generated = await _central(accountsCenter.generate);
        _seed = generated.key;
        _issuedSeedDigest = _seedDigest(_seed);
        _seedId = generated.id;
        _setupState = 'key_ready';
        _seedContext = _currentSeedContext();
        if (_seedContext.isEmpty)
          throw LoginFailure(
            'Não foi possível associar a chave à sessão que a gerou.',
          );
        await _checkpoint();
        generatedNow = true;
      } catch (error) {
        if (_setupState == 'seed_sent') {
          _setupState = error is AccountsCenterReauthRequired
              ? 'seed_reauth'
              : 'seed_uncertain';
        }
        rethrow;
      }
    }
    if (['key_ready', 'activation_rejected'].contains(_setupState)) {
      if (active && !_addingAuthenticator) {
        if (!_savedCentralBindingConfirmed) {
          _phase(
            AccountSecurityPhase.provideKey,
            'O autenticador está ativo, mas a consulta não confirmou a chave pendente. Informe a chave que você já usa.',
          );
          return;
        }
        await _verifyAuthenticatorAndCodes();
        return;
      }
      _phase(
        AccountSecurityPhase.authenticator,
        'Chave fornecida pelo Instagram. O aplicativo gera e envia o código TOTP para ativá-la, sem digitação.',
      );
      if (confirmPending || generatedNow && autoConfirmNewAuthenticator) {
        await _confirmAuthenticator(null);
      }
      return;
    }
    if (['activation_confirmed', 'active'].contains(_setupState)) {
      await _verifyAuthenticatorAndCodes();
      return;
    }
    throw LoginFailure(
      'Estado do autenticador não reconhecido. Confira a configuração no Instagram.',
    );
  }

  Future<void> confirmAuthenticator(String input) =>
      _securityAction(() => _confirmAuthenticator(input));

  // Explicit button action: use this pending server-issued key, with its code
  // computed after all preflight requests and protected writes have finished.
  Future<void> confirmCurrentAuthenticator() =>
      _securityAction(() => _confirmAuthenticator(null));

  Future<void> activateSavedAuthenticator() => _securityAction(() async {
    await _validateAccount();
    await _prepareAuthenticator(confirmPending: true);
  });

  Future<void> _confirmAuthenticator(String? input) async {
    if (phase != AccountSecurityPhase.authenticator ||
        !['key_ready', 'activation_rejected'].contains(_setupState))
      throw LoginFailure(
        'Esta conta não está aguardando o código do autenticador.',
      );
    final entered = input?.replaceAll(RegExp(r'\s+'), '');
    if (entered != null && !RegExp(r'^[0-9]{6}$').hasMatch(entered))
      throw LoginFailure('Digite os seis números do app autenticador.');
    final enteredAt = authenticatorTime;
    // A code copied from our own display can expire while the two account
    // checks run. Recognizing the current/just-ended local window lets us
    // refresh that same key's code; only one code is ever sent to Instagram.
    final fromDisplayedKey =
        entered != null &&
        (entered == generateTotp(_seed, at: enteredAt) ||
            (enteredAt.millisecondsSinceEpoch >= 30000 &&
                entered ==
                    generateTotp(
                      _seed,
                      at: enteredAt.subtract(const Duration(seconds: 30)),
                    )));
    final useCurrentCode = entered == null || fromDisplayedKey;
    _activationTiming = {
      'origem_codigo': entered == null
          ? 'botao_codigo_atual'
          : fromDisplayedKey
          ? 'chave_exibida'
          : 'codigo_manual',
      'recalculado_antes_envio': useCurrentCode,
      'aguardou_nova_janela': false,
    };
    await _validateAccount();
    await _openAccountsCenter(refreshStatus: true);
    if (accountsCenter.twoFactorEnabled == true &&
        _savedCentralBindingConfirmed) {
      await _verifyAuthenticatorAndCodes();
      return;
    }
    if (accountsCenter.twoFactorEnabled != _addingAuthenticator)
      throw LoginFailure(
        'A consulta não confirmou que esta chave aguarda ativação. Confira o diagnóstico antes de continuar.',
      );
    if (pendingKeyNeedsRefresh) {
      await _prepareAuthenticator();
      if (pendingKeyNeedsRefresh)
        throw LoginFailure(
          'A chave pendente pertence a outra sessão. Vincule uma nova chave antes de ativar.',
        );
      return;
    }
    if (!authenticatorFromAccountsCenter) {
      throw LoginFailure(
        'Esta chave pendente pertence ao fluxo anterior. Atualize a configuração antes de ativar.',
      );
    }
    await _openAccountsCenter();
    await _central(() => accountsCenter.prepareConfirmation(_seedId));
    _setupState = 'activation_sent';
    await _checkpoint();
    _phase(AccountSecurityPhase.recovery, 'Confirmando o autenticador…');
    try {
      // Both network validation and the durable receipt precede generation.
      // A slow request must never submit a code computed in an earlier window.
      if (useCurrentCode) {
        final remainingMs =
            30000 - authenticatorTime.millisecondsSinceEpoch % 30000;
        if (remainingMs < 8000) {
          _activationTiming['aguardou_nova_janela'] = true;
          message = 'Aguardando um código novo para ativar o autenticador…';
          _notify();
          await pause(Duration(milliseconds: remainingMs + 250));
        }
      }
      final sendingAt = authenticatorTime;
      final code = useCurrentCode
          ? generateTotp(_seed, at: sendingAt)
          : entered;
      _activationTiming.addAll({
        'relogio': _totpServerTime == null ? 'dispositivo' : 'servidor',
        'segundos_restantes_no_envio':
            30 - (sendingAt.millisecondsSinceEpoch ~/ 1000) % 30,
      });
      // HAR enable mutation identifies the pending seed by account/device/fdid.
      // key_id belongs in the local receipt, not in this mutation's input.
      await _central(() => accountsCenter.enable(_seedId, code));
      _setupState = 'activation_confirmed';
      _keyConfirmation = 'accounts_center_activation';
      await _checkpoint();
    } catch (error) {
      if (_setupState == 'activation_sent') {
        _setupState = error is AccountsCenterFailure && error.rejected
            ? 'activation_rejected'
            : 'activation_uncertain';
        if (_setupState == 'activation_rejected')
          phase = AccountSecurityPhase.authenticator;
      }
      _activationAccessDenied = accountsCenter.lastHttp == 403;
      rethrow;
    }
    await _verifyAuthenticatorAndCodes();
  }

  Future<void> _verifyAuthenticatorAndCodes() async {
    twoFactorConfirmed = false;
    await _openAccountsCenter();
    if (authenticatorFromAccountsCenter) {
      if (_seed.isEmpty ||
          keyMatchesIssuedSeed != true ||
          !accountsCenter.hasActivationFor(_seedId) ||
          _locallyCheckedKey) {
        _savedKeyConfirmed = false;
        throw LoginFailure(
          'A Central de Contas ainda não confirmou a vinculação desta chave.',
        );
      }
      await _central(() => accountsCenter.completion(_seedId));
    } else {
      // Existing keys need a persisted server confirmation or an accepted
      // TOTP login. A generic 2FA flag never confirms an arbitrary key.
      if (_seed.isEmpty ||
          !_savedKeyConfirmed ||
          _locallyCheckedKey ||
          keyMatchesIssuedSeed == false ||
          accountsCenter.twoFactorEnabled != true) {
        _savedKeyConfirmed = false;
        _phase(
          AccountSecurityPhase.provideKey,
          'Valide esta chave em um login TOTP ou vincule uma nova chave pela Central de Contas.',
        );
        return;
      }
    }
    await _finishAuthenticator(const {});
  }

  Future<void> _finishAuthenticator(Map<String, dynamic> security) async {
    _setupState = 'active';
    _activationAccessDenied = false;
    _bindRequestedByUser = false;
    twoFactorConfirmed = true;
    _savedKeyConfirmed = !_locallyCheckedKey;
    if (!_locallyCheckedKey && _keyConfirmation != 'login_totp') {
      _keyConfirmation = authenticatorFromAccountsCenter
          ? 'accounts_center_activation'
          : _keySource == 'instagram_api'
          ? 'instagram_activation'
          : 'previously_saved';
    }
    if (_backupCodes.isEmpty &&
        security['backup_codes'] is List &&
        (security['backup_codes'] as List).isNotEmpty) {
      _backupCodes = _normalizeCodes(security['backup_codes']);
      _recoveryState = 'saved';
    }
    await _checkpoint();
    if (_backupCodes.isEmpty && requireRecoveryCodes) {
      if (_recoveryState != 'none' && _recoveryState != 'rejected')
        throw LoginFailure(
          'O lote anterior ficou sem confirmação. Confira os códigos no Instagram antes de solicitar outro.',
        );
      _recoveryState = 'sent';
      await _checkpoint();
      try {
        final data = await _security('accounts/regen_backup_codes/');
        _recoveryState = 'received';
        _backupCodes = _normalizeCodes(data['backup_codes']);
        _recoveryState = 'saved';
        await _checkpoint();
      } catch (_) {
        if (_recoveryState == 'sent')
          _recoveryState = _refused ? 'rejected' : 'uncertain';
        rethrow;
      }
    }
    _phase(
      AccountSecurityPhase.complete,
      'Autenticador confirmado e chave salva nesta conta.',
    );
    stage = LoginStage.success;
    await _checkpoint();
  }

  @override
  Future<Map<String, dynamic>> serverSession({bool allowStored = false}) async {
    if (phase != AccountSecurityPhase.complete ||
        !identityConfirmed ||
        !twoFactorConfirmed ||
        userId != expectedId ||
        (requireRecoveryCodes && _backupCodes.isEmpty)) {
      throw LoginFailure(
        'Conclua a criação e confirme o 2FA desta conta antes de sincronizar.',
      );
    }
    // Parent constructs an explicit whitelist: no seed/codes/password/flow data.
    return super.serverSession(allowStored: allowStored);
  }

  static bool _hasCheckpoint(Map<String, dynamic>? data) =>
      data != null &&
      (data['challenge'] is Map ||
          data['checkpoint_url'] is String ||
          data['message'] == 'challenge_required' ||
          data['error_type'] == 'checkpoint_required');
  static String? safeInstagramPage(String value) {
    final uri = Uri.tryParse(value);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort && uri.port != 443 ||
        !(uri.host == 'instagram.com' || uri.host.endsWith('.instagram.com')))
      return null;
    return uri.toString();
  }

  static String _checkpointPage(Map<String, dynamic> data) {
    final challenge = data['challenge'];
    final options = [
      data['checkpoint_url'],
      if (challenge is Map) challenge['url'],
    ];
    for (final value in options.whereType<String>()) {
      final safe = safeInstagramPage(
        value.startsWith('/') ? 'https://www.instagram.com$value' : value,
      );
      if (safe != null && !Uri.parse(safe).path.startsWith('/api/'))
        return safe;
    }
    return 'https://www.instagram.com/challenge/';
  }

  void clearSensitiveInput() {}
}

Iterable<Object?> embeddedRegistrationValues(Object? data) sync* {
  yield* responseValues(data);
  for (final text in responseValues(data).whereType<String>()) {
    if (!text.contains('registration_response') || text.length > 524288)
      continue;
    for (
      var index = 0, count = 0;
      index < text.length && count < 200;
      index++
    ) {
      if (text[index] != '"') continue;
      try {
        final parser = LiteralParser(text, index);
        final value = parser.read();
        index = parser.offset - 1;
        count++;
        if (value is String && value.contains('registration_response'))
          yield* responseValues(value);
      } on FormatException {
        /* not a static JSON string */
      }
    }
  }
}

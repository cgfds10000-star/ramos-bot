# Ramos Bot · Site

Painel React com backend Python e login completo no navegador. Abra uma sessão para informar usuário, senha e código 2FA. Nenhum aplicativo, celular conectado ou programa no PC é necessário para usar o site publicado.

## Login do ZIP no site

O Docker compila `backend/dart_login/bin/login.dart` em `/app/bin/ramos-login`. O worker usa esse processo para login; a ordem das APIs, os templates, o parser Bloks, o transporte HTTP/2 e a geração TOTP vêm diretamente de `RamosBot-Dart-Bloks-v11(1).zip`. As referências originais do ZIP e as correções do site estão registradas em `backend/dart_login/source-sha256.json`. O cliente mantém a ordem e os campos das APIs; a leitura do AAC usa primeiro `layout.bloks_payload.data`, como o Python, para evitar que uma tela grande esgote o limite da busca genérica.

O adaptador substitui o MethodChannel Android por pipes locais. A identidade usa secp256r1, assinaturas DER e o envelope USDID equivalente ao Kotlin do ZIP; a senha usa RSA/PKCS1 e AES-256-GCM no mesmo formato. O padrão segue `LocalLogin.authenticatorOnly=true`. O backend continua aceitando o modo `auto` para clientes que o selecionarem.

- **Sessões:** criar e escolher uma sessão abre o login no próprio site. Contas salvas podem ser selecionadas e reconectadas.
- **2FA:** o código numérico ou a chave Base32 com espaços continua o mesmo processo e contexto. O Dart gera o TOTP no envio, ajustando seu relógio pelo cabeçalho Date do Instagram. A chave e a senha não são gravadas.
- **Sessão salva:** o cliente confirma a conta pela API antes de reutilizar o login. Uma sessão confirmada mais recente substitui um checkpoint Dart incompleto ou divergente; seus cookies e IDs de dispositivo são restaurados juntos. Uma importação validada invalida o checkpoint anterior. Depois da autenticação, o estado é convertido localmente para o formato das ações do backend, sem um segundo login.
- **Chave da senha:** o método Python `password_publickeys()` considera os cabeçalhos públicos do primeiro retorno de `launcher/sync/`, inclusive HTTP 401. O cliente Dart aceita essa resposta somente nessa consulta e quando há chave pública e ID válido completos; a criptografia valida a chave antes do envio da senha. Um 401 sem o par completo, 403 e 429 interrompem a tentativa. O diagnóstico registra apenas presença dos campos e categorias limitadas da mensagem do provedor.
- **Erros:** 429, recusa de senha, contexto ausente e resposta sem sessão encerram a tentativa sem repetir automaticamente senha ou código. O diagnóstico pode ser exportado nas opções da sessão.
- **Persistência:** identidade, cookies e estado da sessão usam o armazenamento existente, com Fernet quando `RAMOS_ENCRYPTION_KEY` está configurado. A exclusão da conta remove também o estado Dart.

A conexão direta usa o transporte original do app: HTTP/2, ALPN h2 e TLS mínimo 1.3. Se houver um proxy escolhido, todas as chamadas continuam por ele usando requests, mantendo a mesma sequência e os mesmos campos da API; esse caminho não reproduz o transporte TLS do app. O servidor usa sua própria chave privada em lugar do Android Keystore. Portanto, protocolo igual não garante a mesma decisão do Instagram sobre uma origem de servidor.

O fluxo `app-zip-v11-web-session4` corrige a restauração da sessão e registra `origem_estado` no diagnóstico, sem incluir cookies ou credenciais. A correção não altera chamadas de uma tentativa nova. Nos diagnósticos recebidos com `chave_senha.mensagem_provedor=aguardar_alguns_minutos`, `launcher/sync/` retornou HTTP 401 sem chave pública; a senha e o código 2FA ainda não tinham sido enviados. Esse retorno não foi reproduzido em uma autenticação real nos testes locais.

O Docker define `RAMOS_DART_LOGIN=/app/bin/ramos-login`. Sem essa variável, o desenvolvimento local mantém o login Python anterior. O executável `RAMOS_DART_TRANSPORT=/app/bin/ramos-h2` continua disponível para as ações autenticadas existentes. O app em `mobile/` é um cliente opcional legado; o site não depende dele.

## Validação

As regressões usam contas e respostas sintéticas, sem autenticar uma conta real. Incluem a comparação de 10 ou 11 chamadas com o oráculo Python, nas variantes auto, SMS, backup e autenticador; o processo web completo; códigos e chaves agrupadas; identidade e envelope criptográfico; persistência e sessão salva; 429 e contexto ausente. O transporte também é testado contra um servidor local TLS/HTTP2.

```bash
cd backend/dart_login
dart pub get --enforce-lockfile
dart analyze bin/login.dart
dart compile exe bin/login.dart -o /tmp/ramos-login
dart run tool/test_login.dart
dart run tool/test_preparation.dart
dart run tool/test_password_keys.dart
dart run tool/test_python_parity.dart
dart run tool/test_saved_session.dart
dart run tool/test_totp.dart
dart compile exe tool/fixture_login.dart -o /tmp/ramos-login-fixture
cd ../dart_transport
dart pub get --enforce-lockfile
dart compile exe bin/bridge.dart -o /tmp/ramos-h2
cd ../..
RAMOS_TEST_APP_LOGIN=/tmp/ramos-login-fixture RAMOS_TEST_DART_TRANSPORT=/tmp/ramos-h2 python -m unittest discover -s tests -v
npm test
npm run build
```

## Fila do Viralize em Macros

1. Conecte suas contas do Instagram em **Sessões**. Abra **Macros**, informe o token do Viralize (`vzs_…`), selecione as sessões conectadas e clique em **Aplicar plugin**.
2. Escolha **Seguir perfis**, **Curtir publicações** ou **Seguir e curtir**, o limite da rodada e o **Ritmo das ações**, e clique em **Iniciar**. Cada sessão processa uma tarefa por vez, até o limite escolhido. Se já houver uma ação pendente, ela é retomada em vez de aceitar outra oferta. No modo contínuo, uma fila vazia mantém o executor aguardando novas tarefas.
3. O executor Python usa o perfil ou a publicação da tarefa. O Viralize só recebe a ação para análise após a confirmação do Instagram. Solicitações pendentes, curtidas que já existiam e ações inconclusivas não são enviadas. A recompensa depende da análise do Viralize.
4. **Pular tarefa** aparece quando é possível ignorar a oferta ou encerrar a ação aceita. **Interromper** cancela a rodada quando possível; não desfaz solicitações já enviadas. O andamento aparece na aba Logs, com horário, descrição e identificação da sessão.

O token é enviado por Bearer à API oficial apenas nas ações do Viralize. O navegador conserva a chave localmente; a execução no servidor também a conserva em `executions.json`, usando a proteção de armazenamento descrita abaixo, para permitir a retomada. O token não é incluído nos dados públicos da sessão nem nos logs. Só Instagram é executado nesta integração; não são postados comentários nem executadas tarefas de TikTok. O login e o 2FA existentes não mudam.

Se o painel mostrar um bloqueio do Cloudflare, o fato de o site abrir no navegador não garante que o servidor do Ramos Bot consiga acessar a API. Envie o código do bloqueio e o ID da requisição, quando exibido, ao suporte do Viralize para verificar o acesso da integração. Não envie seu token ao suporte.

## Ritmo das ações em Macros

O seletor **Ritmo das ações** controla o fluxo normal: consultar a tarefa → aguardar → aceitar → aguardar → executar no Instagram → aguardar → confirmar no Viralize → aguardar a próxima tarefa. O ritmo padrão é **Moderado**. As durações variam dentro das faixas abaixo, sorteadas a cada etapa, em segundos.

| Ritmo | Antes de aceitar e confirmar | Antes de executar | Entre tarefas | Entre rodadas contínuas |
| --- | --- | --- | --- | --- |
| Moderado | 2–4 s | 4–8 s | 30–60 s | 60–120 s |
| Pausado | 3–6 s | 6–12 s | 60–90 s | 120–180 s |
| Lento | 4–8 s | 8–15 s | 90–150 s | 180–300 s |

O painel mostra **Em intervalo** e a contagem regressiva de cada sessão. **Interromper** encerra a pausa imediatamente. O ritmo escolhido fica salvo no navegador e em cada execução no servidor; prazos pendentes sobrevivem ao reinício. O intervalo entre tarefas também se aplica no modo de rodada única. Ao atingir o limite, a rodada única termina imediatamente; o modo contínuo usa o intervalo entre rodadas.

As faixas são configurações iniciais de espaçamento, sem garantir um tempo ideal para todas as contas ou reproduzir uma pessoa. A consulta de fila vazia continua a cada 30 segundos. Erros, bloqueios e verificações continuam pausando o executor, sem novas tentativas automáticas. Uma interrupção depois de executar a ação no Instagram e antes de confirmar continua exigindo revisão, para evitar repetir a ação.

A API de início individual ou em lote aceita `speed` com `moderate`, `calm` ou `slow`. Clientes antigos que omitem o campo usam `moderate`; valores desconhecidos são recusados antes de iniciar qualquer sessão. O snapshot de estado inclui `viralize_pacing` com as faixas usadas pelo servidor e, por execução, `speed`, `phase` e `next_check_at`.

## Histórico de atividades

Logs usa uma tabela com **Hora** e **Descrição**, busca, filtros de sessão e período, filtros de severidade e ordenação. A faixa de cada linha é azul para informações, verde para sucessos, amarela para avisos, vermelha para erros e roxa para comandos. O tipo também fica disponível para leitores de tela. Os horários usam o fuso do navegador; registros novos incluem a data para os filtros Hoje e Últimos 7 dias. A exportação conserva as mensagens completas.

## Desenvolvimento

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
npm ci
npm run dev
```

O comando de desenvolvimento inicia Vite e Python juntos. Para compilar: `npm run build`. Para executar a compilação: `.venv/bin/python backend/app.py`. A interface fica em `dist/client`.

```bash
npm test
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

## Executar em um servidor próprio

O `Dockerfile` compila o React e executa o Python no mesmo serviço. Configure `RAMOS_ENCRYPTION_KEY` ao publicar e use HTTPS. O painel abre sem senha e recebe um cookie assinado `ramos_access`, HttpOnly, Secure e SameSite=Strict. Cada navegador tem seu próprio armazenamento no servidor: contas, sessões, macros, proxy e execuções ficam separados. O cookie também identifica o espaço do aplicativo Flutter, sem mudar o fluxo de login local do Instagram.

Gere a chave de criptografia com:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Monte um volume persistente em `/data`. A chave de criptografia precisa permanecer a mesma entre reinicializações. Com a chave configurada, os dados e sessões são gravados com Fernet. No uso local sem chave, os arquivos ficam privados na pasta `data`; senhas e códigos não são gravados em disco. A remoção de uma conta apaga a sessão salva. Logs ficam em memória e podem ser exportados antes de reiniciar.

Os dados de novos navegadores ficam em `/data/browsers/ID`. O índice fica protegido pela mesma criptografia do volume. A janela anônima recebe outro espaço; ao perder o cookie, um novo acesso começa vazio. As execuções salvas continuam no servidor e são retomadas após reinício mesmo sem o navegador aberto. Não coloque segredos em variáveis `VITE_*`, no código React ou no repositório.

Na atualização de um volume antigo, os arquivos compartilhados existentes são preservados. O primeiro cookie antigo ainda válido e assinado recupera esse armazenamento; novos visitantes e outros cookies antigos recebem espaços diferentes. `RAMOS_ADMIN_PASSWORD` deve permanecer configurada durante essa migração para validar o cookie antigo, mas não exige mais senha na interface. Não apague os cookies do navegador original antes de abrir a versão nova. O token geral `RAMOS_API_KEY` não permite acessar os espaços de outros navegadores no servidor publicado.

## Proxy das sessões

A aba Proxy usa campos separados de host, porta, usuário e senha, com configuração avançada para HTTP, HTTPS ou SOCKS5. Ela salva uma conexão única para Instagram (login, 2FA, API privada, pública e GraphQL) e Viralize. Aceita URLs HTTP/HTTPS/SOCKS5 e o formato `host:porta:usuario:senha`. SOCKS5 usa DNS remoto. As credenciais ficam no servidor e não retornam ao navegador. Campos de autenticação não editados mantêm os valores salvos; a opção de remover credenciais fica na configuração avançada. Ativar, trocar ou desativar o proxy desconecta as sessões; operações em andamento precisam terminar primeiro.

“Salvar e aplicar” verifica o IP pelo servidor usando HTTPS com ipify. “Verificar conexão” repete somente essa verificação. O IP exibido é o último observado, com data e hora; proxies rotativos podem mudar o IP entre conexões. Falhas do proxy encerram a chamada, sem repetir diretamente. A comunicação do navegador com o painel continua usando HTTPS normalmente.

A saída padrão é a conexão direta do servidor Railway. Na primeira inicialização desta revisão, a configuração antiga de proxy/saída pelo PC é limpa, inclusive no volume persistente; `RAMOS_INITIAL_PROXY` não é mais importada. O painel não depende de um agente, túnel ou navegador do PC. A aba Proxy permanece disponível somente para uma nova configuração explícita posterior.

## Execução no servidor

Configurações informa o modo `server`: todas as sessões selecionadas são enviadas ao servidor juntas ao tocar em Iniciar. Os processos e a fila continuam após a resposta HTTP e independem do navegador. Fechar a página ou perder a internet do celular não interrompe a rodada aceita pelo servidor. Ao reabrir o painel, o estado atual volta por `/api/state`. Em Configurações, Execução contínua mantém o executor esperando por novas tarefas e iniciando novas rodadas depois de alcançar o limite. A consulta à fila vazia aguarda 30 segundos e pode ser interrompida imediatamente. Desative essa opção antes de iniciar para executar apenas uma rodada. Erros da API, limites e verificações pausam a execução, sem repetir tentativas bloqueadas.

O andamento e a chave da API ficam em `executions.json`, protegido com a mesma criptografia do servidor. Ao reiniciar, o servidor valida a sessão salva e retoma execuções que estavam aguardando ou entre tarefas, sem precisar do navegador. Uma ação interrompida durante aceite, execução ou confirmação fica pausada para revisão, sem reenvio automático. O botão Interromper cancela também a retomada futura. O servidor continua precisando de uma conexão própria ativa.


## Verificar esta revisão do login

`GET /api/health` identifica o fluxo `script-web-dart-http2-v5` e o SHA implantado. O diagnóstico da conexão direta deve mostrar `revisao: caa-6-dart-http2`, `transporte_privado: dart-http2`, `http_version: 2`, `alpn: h2` e `tls_minima: 1.3` quando houver resposta HTTP. O registro do dispositivo agora aparece nas etapas quando executado; os indicadores de registro confirmado/reutilizado distinguem uma identidade nova de uma já registrada. Os testes cobrem o worker real com respostas externas simuladas, incluindo usuário/senha → desafio → chave Base32 agrupada → TOTP renovado no envio → sessão conectada, consumo único do desafio e ausência de segredos no disco/estado público. As regressões do APK verificam o identificador nativo em modo automático, troca de contexto entre telas, transição de AP para TOTP/nativo, backup, sessão recebida durante preparação e interrupção sem reenvio após timeout. Não é executado login real durante os testes.


O diagnostico do servidor inclui o transporte privado/publico realmente usado, versoes de dependencias HTTP, presenca de proxy, classificacao da ultima rota e apenas indicadores booleanos da resposta de chave de senha. Mensagens do provedor sao classificadas em categorias fixas; URLs completas, cookies, tokens e valores de chaves nao sao exportados. Isso permite distinguir um 401 em `launcher/sync/` de uma falha no envio do codigo, sem presumir bloqueio de IP.

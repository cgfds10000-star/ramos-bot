import React, {useEffect, useState} from 'react';
import {Eye, EyeOff, Instagram, KeyRound, LoaderCircle, Plus, ShieldCheck, Square, UserRound} from 'lucide-react';
import SessionLoginDialog from './SessionLoginDialog.jsx';
import SessionTabs from './SessionTabs.jsx';
import VerificationForm from './VerificationForm.jsx';
import {sessionBusy} from './api.js';
import './session-login.css';

export default function BrowserLogin({api, state, session, online, pending, error, act, refresh, onSelect, onNew, onOptions, onClose}) {
  const account = state.accounts.find(item => item.id === session?.account_id);
  const [username, setUsername] = useState(account?.username || '');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [sending, setSending] = useState(false);
  const busy = sessionBusy(session);
  useEffect(() => {
    setUsername(account?.username || ''); setPassword(''); setShowPassword(false);
  }, [session?.id, account?.username]);

  async function login(event) {
    event.preventDefault();
    if (sending || pending || busy || !session) return;
    setSending(true);
    const entered = password;
    setPassword('');
    try {
      await act(() => api.post(`/sessions/${session.id}/login`, {username: username.trim(), password: entered}));
    } finally { setSending(false); }
  }

  return <SessionLoginDialog active onClose={onClose}>
    <SessionTabs sessions={state.sessions} selectedId={session?.id} onSelect={onSelect} onOptions={onOptions}/>
    <section className="session-card" id="session-panel" role="tabpanel" aria-label="Conectar conta">
      <div className="session-content">
        {!session ? <div className="session-connected"><Instagram size={32}/><h1>Conecte sua conta</h1><p>Crie uma sessão para entrar pelo site.</p><button disabled={!online || pending} onClick={onNew}><Plus size={17}/>Nova sessão</button></div>
          : session.challenge?.kind === 'approval' ? <div className="session-progress"><ShieldCheck size={30}/><h1>Confirme no Instagram</h1><p>{session.challenge.message}</p><button disabled={!online || pending} onClick={() => act(() => api.post(`/sessions/${session.id}/input`, {challenge_id: session.challenge.id, approval: true}))}>Verificar aprovação</button><button disabled={pending} onClick={() => act(() => api.post(`/sessions/${session.id}/stop`))}>Cancelar</button></div>
          : session.challenge ? <VerificationForm key={session.challenge.id} api={api} sessionId={session.id} challenge={session.challenge} pending={pending} online={online} onSubmitted={refresh}/>
          : busy ? <div className="session-progress" role="status"><LoaderCircle className="spin" size={32}/><h1>Conectando conta</h1><p>Aguardando a resposta do Instagram…</p><button disabled={!online || pending} onClick={() => act(() => api.post(`/sessions/${session.id}/stop`))}><Square size={16}/>Interromper</button></div>
          : session.authenticated ? <div className="session-connected"><ShieldCheck size={36}/><h1>@{account?.username}</h1><p>Sessão conectada. Você pode continuar no painel.</p><div><button onClick={onClose}>Continuar</button><button disabled={!online || pending} onClick={() => act(() => api.post(`/sessions/${session.id}/disconnect`))}>Desconectar</button></div></div>
          : <form className="login-form" onSubmit={login}>
            <h1>Entrar no Instagram</h1>
            {state.accounts.length > 0 && <label className="saved-account"><span>Conta salva</span><select aria-label="Conta salva" value={state.accounts.some(item => item.username === username) ? username : ''} onChange={event => { setUsername(event.target.value); setPassword(''); }} disabled={pending || sending}><option value="">Outra conta</option>{state.accounts.map(item => <option key={item.id} value={item.username}>@{item.username}</option>)}</select></label>}
            <label className="login-field"><UserRound aria-hidden="true"/><input aria-label="Usuário do Instagram" autoComplete="username" autoCapitalize="none" spellCheck={false} value={username} onChange={event => setUsername(event.target.value)} placeholder="Usuário do Instagram" maxLength={30} disabled={pending || sending} required/></label>
            <label className="login-field"><KeyRound aria-hidden="true"/><input aria-label="Senha do Instagram" type={showPassword ? 'text' : 'password'} autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} placeholder="Senha" maxLength={1000} disabled={pending || sending} required={!state.accounts.some(item => item.username.toLowerCase() === username.toLowerCase() && item.has_session)}/><button className="icon-button" type="button" aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'} onClick={() => setShowPassword(value => !value)}>{showPassword ? <EyeOff size={19}/> : <Eye size={19}/>}</button></label>
            <button className="connect-button" disabled={!online || pending || sending}>{sending ? 'Conectando…' : 'Conectar conta'}</button>
          </form>}
        {session?.status === 'error' && <div className="session-login-failure" role="alert">
          <p>{[...state.logs].reverse().find(item => item.session_id === session.id && item.tone === 'error')?.message || 'O login não foi concluído. Confira o diagnóstico.'}</p>
          <button type="button" className="text-button" disabled={pending} onClick={async () => {
            const report = await act(() => api.request(`/diagnostic/${session.id}`));
            if (!report) return;
            const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: 'application/json'}));
            const link = document.createElement('a'); link.href = url; link.download = 'ramos-diagnostico.json'; link.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          }}>Exportar diagnóstico</button>
        </div>}
        {error && <div className="error-banner" role="alert">{error}</div>}
      </div>
      <footer className="session-footer"><span>{session?.authenticated ? 'Conectada' : busy ? 'Autenticando' : 'Login pelo site'}</span><span>RAMOS BOT</span></footer>
    </section>
    <div className="workspace-actions"><button type="button" className="text-button" onClick={onNew} disabled={!online || pending}><Plus size={15}/>Nova sessão</button></div>
  </SessionLoginDialog>;
}

import { useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { ApiError, apiGet, apiPost } from './lib/api';
import type { MeResponse } from './lib/types';
import light from './assets/brand/lockup-light.svg';
import dark from './assets/brand/lockup-dark.svg';
import './styles/session.css';

type Options = { password?: boolean; setup?: boolean; unconfigured?: boolean; oidc?: boolean; external?: string };
const explain = (e: unknown) => e instanceof ApiError ? e.detail : 'Oddleaf is unreachable. Check your connection and retry.';
const reload = () => window.location.reload();

function PasswordInput({ label, name, fresh }: { label: string; name: string; fresh?: boolean }) {
  const [visible, setVisible] = useState(false);
  return <div>
    <label htmlFor={name}>{label}</label>
    <div className="pass-field">
      <input id={name} name={name} type={visible ? 'text' : 'password'} required
        minLength={fresh ? 15 : 1} maxLength={256} autoComplete={fresh ? 'new-password' : 'current-password'} />
      <button className="text-action" type="button" onClick={() => setVisible(!visible)}
        aria-label={(visible ? 'Hide ' : 'Show ') + label}>{visible ? 'Hide' : 'Show'}</button>
    </div>
  </div>;
}

function Form({ setup, change = false }: { setup?: boolean; change?: boolean }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    if ((setup || change) && fields.repeat !== (change ? fields.new_password : fields.password)) {
      setError('The passphrases don’t match.');
      return;
    }
    delete fields.repeat;
    setBusy(true);
    setError('');
    try {
      await apiPost('/auth/' + (change ? 'password' : setup ? 'setup' : 'login'), fields);
      reload();
    } catch (err) {
      setError(explain(err)); setBusy(false);
    }
  }
  return <form onSubmit={submit} className="login-form">
    {setup && <label>Setup code<input type="password" name="setup_code" autoComplete="one-time-code" required /></label>}
    {!change && <label>Username<input name="name" required autoCapitalize="none" spellCheck={false} autoComplete="username" maxLength={64} /></label>}
    <PasswordInput name="password" label={change ? 'Current passphrase' : 'Passphrase'} fresh={setup} />
    {change && <PasswordInput name="new_password" label="New passphrase" fresh />}
    {(setup || change) && <>
      <small>Use at least 15 characters. Spaces are welcome.</small>
      <PasswordInput name="repeat" label="Confirm passphrase" fresh />
    </>}
    {error && <div className="login-error" role="alert">{error}</div>}
    <button className="btn btn-primary" disabled={busy}>{busy ? 'Please wait…' : change ? 'Change and sign out everywhere' : setup ? 'Create administrator' : 'Sign in'}</button>
  </form>;
}

function SignIn({ notice }: {notice: string}) {
  const [options, set] = useState<Options>();
  const [error, fail] = useState(notice);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    apiGet<Options>('/auth/options').then(set).catch(e => fail(explain(e)));
  }, []);
  async function sso() {
    setBusy(true);
    try {
      const {url} = await apiPost<{url: string}>('/auth/sso');
      sessionStorage.setItem('oddleaf-return', location.search);
      window.location.assign(url);
    } catch (e) { setBusy(false); fail(explain(e)); }
  }
  const title = options?.setup ? 'Create the first administrator' : options?.unconfigured ? 'Finish setup on the server' : 'Sign in to Oddleaf';
  return <main className="login-page"><section aria-label="Console access" className="login-box">
    <img src={document.documentElement.dataset.theme === 'dark' ? dark : light} alt="Oddleaf" />
    <h1>{title}</h1>
    {error && <div role="alert" className="login-error">{error}</div>}
    {options?.unconfigured && <p>Ask the server operator to create an administrator with <code>oddleaf-operators create NAME --role admin</code> or configure a one-time setup code.</p>}
    {options?.external && <p>{options.external === 'local' ? 'This engine accepts API tokens only. Enable dashboard mode for browser sign-in.' : 'Access is managed upstream. Reconnect through your organization’s sign-in gateway.'}</p>}
    {options?.setup && <p>Use the one-time code from your deployment. This account manages the console and its alert destinations.</p>}
    {options?.oidc && <button className="btn login-sso" disabled={busy} onClick={sso}>Continue with single sign-on <span>→</span></button>}
    {options?.oidc && options.password && <div className="login-divider">or use a local account</div>}
    {options?.password && !options.unconfigured && <Form setup={options.setup} />}
    {((!options && error) || options?.external || options?.unconfigured) && <button className="btn" onClick={reload}>Check again</button>}
    {options?.password && !options.setup && !options.unconfigured &&
      <details><summary>Can’t sign in?</summary><p>Ask your server operator to reset your local passphrase. For single sign-on, use your organization’s account recovery.</p></details>}
  </section></main>;
}

export function SessionGate({children}: { children: (me: MeResponse) => ReactNode }) {
  const [me, set] = useState<MeResponse | null>();
  const [notice, message] = useState('');
  useEffect(() => {
    const saved = localStorage.getItem('oddleaf-theme');
    document.documentElement.dataset.theme = saved || (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light');
    let live = true;
    const reason = new URLSearchParams(location.search).get('signin');
    if (reason) {
      message(reason === 'group' ? 'Your account has no assigned Oddleaf group. Contact an administrator.' : 'Single sign-on failed or expired. Start again.');
      history.replaceState(null, '', location.pathname);
    }
    const back = sessionStorage.getItem('oddleaf-return');
    sessionStorage.removeItem('oddleaf-return');
    if (!reason && back?.startsWith('?')) history.replaceState(null, '', location.pathname + back);
    apiGet<MeResponse>('/v1/me').then(user => { if (live) set(user); }).catch(e => {
      if (!live) return;
      if (!(e instanceof ApiError) || e.status !== 401) message(explain(e));
      set(null);
    });
    return () => {live = false;};
  }, []);
  useEffect(() => {
    if (!me) return;
    const expire = () => { set(null); message('Your session ended. Sign in again to continue.'); };
    window.addEventListener('oddleaf-unauthorized', expire);
    const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('oddleaf-auth') : null;
    if (channel) channel.onmessage = expire;
    let active = false;
    const input = () => { active = true; };
    const poll = async () => {
      try {
        if (active && me.auth_mode.startsWith('dashboard-')) {
          active = false;
          await apiPost('/auth/touch');
        }
        const next = await apiGet<MeResponse>('/v1/me');
        if (next.operator !== me.operator || next.role !== me.role) reload();
      } catch (e) { if (e instanceof ApiError && [401,403].includes(e.status)) expire(); }
    };
    const timer = window.setInterval(poll, 20000);
    window.addEventListener('focus', poll);
    const events = ['keydown','pointerdown','scroll','wheel'];
    events.forEach(name => window.addEventListener(name, input, true));
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', poll);
      window.removeEventListener('oddleaf-unauthorized', expire);
      events.forEach(name => window.removeEventListener(name, input, true));
      channel?.close();
    };
  },[me]);
  if (me === undefined) return null;
  return me ? children(me) : <SignIn notice={notice} />;
}

export function AccountMenu({me}: {me: MeResponse}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [change, changing] = useState(false);
  const [error, fail] = useState('');
  if (!me.auth_mode.startsWith('dashboard-')) return null;
  async function logout(all: boolean) {
    try {
      await apiPost(all ? '/auth/logout-all' : '/auth/logout');
      if (typeof BroadcastChannel !== 'undefined') {
        const c = new BroadcastChannel('oddleaf-auth'); c.postMessage('end'); c.close();
      }
      reload();
    } catch (e) { fail(explain(e)); }
  }
  return <>
    <button type="button" className="account-badge" aria-label="Your account" title={me.operator}
      onClick={() => {changing(false); dialog.current?.showModal();}}>{me.operator.slice(0,1).toUpperCase()}</button>
    <dialog className="login-box login-dialog" ref={dialog} onKeyDown={e => e.stopPropagation()}>
      <button className="text-action close-account" onClick={() => dialog.current?.close()}>Close</button>
      <h1>{change ? 'Change passphrase' : 'Your account'}</h1>
      <p><strong>{me.operator}</strong><br/>{me.role} · {me.auth_mode === 'dashboard-oidc' ? 'Single sign-on' : 'Local account'}</p>
      {error && <div role="alert" className="login-error">{error}</div>}
      {change ? <Form change /> : <div className="login-form">
        {me.auth_mode === 'dashboard-password' && <button className="btn" onClick={() => changing(true)}>Change passphrase</button>}
        <button className="btn btn-primary" onClick={() => logout(false)}>Sign out</button>
        <button className="text-action" onClick={() => logout(true)}>Sign out of all Oddleaf sessions</button>
      </div>}
    </dialog>
  </>;
}

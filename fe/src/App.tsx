import { useEffect, useState, type FormEvent } from 'react'
import { api, ApiError, authorizeContinuation, policyLabels, type Site, type User } from './api'
import { SiteEditor, UserEditor } from './Editors'
import './style.css'

type Panel = 'sites' | 'users' | 'profile'
type Editor = { type: 'site'; item?: Site } | { type: 'user'; item?: User }

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : '请求失败，请重试'
}

function Brand() {
  return <div className="brand"><span className="mark" aria-hidden="true">⌁</span><span>Homelab <b>Gateway</b></span></div>
}

function Login({ signedIn }: { signedIn: (user: User) => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const data = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    try {
      const user = await api<User>('login', 'POST', { username: String(data.get('username')).trim(), password: data.get('password') })
      signedIn(user)
    } catch (reason) {
      setError(reason instanceof ApiError && reason.status === 401 ? '用户名或密码错误' : errorMessage(reason))
    } finally { setBusy(false) }
  }
  return <main className="login"><Brand /><form onSubmit={login} className="login-form">
    <h1>账户登录</h1>
    <label>用户名<input name="username" autoComplete="username" autoFocus required /></label>
    <label>密码<input name="password" type="password" autoComplete="current-password" required /></label>
    {error && <p className="error" role="alert">{error}</p>}
    <button className="primary" disabled={busy}>{busy ? '登录中…' : '登录'}</button>
  </form></main>
}

function Status({ enabled }: { enabled: boolean }) {
  return <span className={'status' + (enabled ? ' enabled' : '')}>{enabled ? '已启用' : '已停用'}</span>
}

function Console({ user, setSession }: { user: User; setSession: (value: User | null) => void }) {
  const admin = user.role === 'admin'
  const [panel, setPanel] = useState<Panel>(admin ? 'sites' : 'profile')
  const [directory, setDirectory] = useState<{ users: User[]; sites: Site[] } | null>(null)
  const [revision, setRevision] = useState(0)
  const [editor, setEditor] = useState<Editor | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Site | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  function refresh() { setError(''); setDirectory(null); setRevision(v => v + 1) }
  useEffect(() => {
    if (!admin) return
    let current = true
    Promise.all([api<User[]>('users'), api<Site[]>('sites')])
      .then(([users, sites]) => { if (current) setDirectory({ users, sites }) })
      .catch(reason => {
        if (!current) return
        if (reason instanceof ApiError && reason.status === 401) setSession(null)
        else setError(errorMessage(reason))
      })
    return () => { current = false }
  }, [admin, revision, setSession])
  async function execute(task: () => Promise<void>) {
    if (busy) return
    setBusy(true)
    setError('')
    try { await task() } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) setSession(null)
      else setError(errorMessage(reason))
    } finally { setBusy(false) }
  }
  const activePanel = admin ? panel : 'profile'
  const titles = { sites: '站点管理', users: '用户管理', profile: '我的账户' }
  function select(next: Panel) { setPanel(next); setEditor(null); setPendingDelete(null); setError('') }
  return <div className="console"><header><div className="bar"><Brand /><div className="account"><span>{user.username}</span>
    <button disabled={busy} onClick={() => execute(async () => { await api('logout', 'POST', {}); setSession(null) })}>退出登录</button>
  </div></div></header>
    <main className="workspace">
      <nav aria-label="控制台">{(admin ? ['sites', 'users', 'profile'] as const : ['profile'] as const).map(item =>
        <button key={item} aria-current={activePanel === item ? 'page' : undefined} disabled={busy} onClick={() => select(item)}>{titles[item]}</button>)}</nav>
      <div className="heading"><h1>{titles[activePanel]}</h1>
        {admin && activePanel !== 'profile' && !editor && directory && <button className="primary" disabled={busy} onClick={() => {
          setPendingDelete(null); setError(''); setEditor({ type: activePanel === 'sites' ? 'site' : 'user' })
        }}>{activePanel === 'sites' ? '新建站点' : '新建用户'}</button>}
      </div>
      {error && <div className="error" role="alert">{error}{admin && !directory && <button onClick={refresh}>重试</button>}</div>}
      {activePanel === 'profile' && <dl className="profile"><dt>用户名</dt><dd>{user.username}</dd><dt>角色</dt><dd>{admin ? '管理员' : '普通用户'}</dd><dt>状态</dt><dd><Status enabled={user.enabled} /></dd></dl>}
      {activePanel !== 'profile' && !directory && !error && <p role="status">正在读取…</p>}
      {activePanel === 'users' && directory && (editor?.type === 'user'
        ? <UserEditor key={editor.item?.id ?? 'new'} user={editor.item} busy={busy} close={() => setEditor(null)} save={value => execute(async () => {
          const saved = await api<User>(editor.item ? 'users/' + editor.item.id : 'users', editor.item ? 'PUT' : 'POST', value)
          if (saved.id === user.id) setSession(saved.enabled ? saved : null)
          setEditor(null); refresh()
        })} />
        : <div className="list"><table><thead><tr><th>用户名</th><th>角色</th><th>状态</th><th>操作</th></tr></thead><tbody>
          {directory.users.map(member => <tr key={member.id}><td>{member.username}</td><td>{member.role === 'admin' ? '管理员' : '普通用户'}</td><td><Status enabled={member.enabled} /></td>
            <td><button disabled={busy} onClick={() => { setError(''); setEditor({ type: 'user', item: member }) }}>编辑</button></td></tr>)}
        </tbody></table></div>)}
      {activePanel === 'sites' && directory && (editor?.type === 'site'
        ? <SiteEditor key={editor.item?.id ?? 'new'} site={editor.item} users={directory.users} busy={busy} close={() => setEditor(null)} save={value => execute(async () => {
          await api(editor.item ? 'sites/' + editor.item.id : 'sites', editor.item ? 'PUT' : 'POST', value)
          setEditor(null); refresh()
        })} />
        : <>
          {pendingDelete && <section className="confirm" role="alert"><p>确认删除站点「{pendingDelete.name}」？</p><div className="actions">
            <button disabled={busy} onClick={() => setPendingDelete(null)}>取消</button><button className="danger" disabled={busy} onClick={() => execute(async () => {
              await api('sites/' + pendingDelete.id, 'DELETE', {}); setPendingDelete(null); refresh()
            })}>确认删除</button>
          </div></section>}
          {directory.sites.length === 0 ? <div className="empty">暂无站点</div> : <div className="list"><table><thead><tr><th>站点</th><th>上游地址</th><th>访问权限</th><th>状态</th><th>操作</th></tr></thead><tbody>
            {directory.sites.map(site => <tr key={site.id}><td><strong>{site.name}</strong><small>{site.public_url}</small></td><td>{site.upstream_url}</td>
              <td>{policyLabels[site.policy]}</td><td><Status enabled={site.enabled} /></td><td><div className="row-actions"><button disabled={busy} onClick={() => { setError(''); setPendingDelete(null); setEditor({ type: 'site', item: site }) }}>编辑</button>
                <button disabled={busy} onClick={() => { setError(''); setPendingDelete(site) }}>删除</button></div></td></tr>)}
          </tbody></table></div>}
        </>)}
    </main></div>
}

export function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined)
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let current = true
    api<User>('me').then(value => { if (current) setUser(value) }).catch(reason => {
      if (!current) return
      if (reason instanceof ApiError && reason.status === 401) setUser(null)
      else setError(errorMessage(reason))
    })
    return () => { current = false }
  }, [attempt])
  const next = authorizeContinuation(window.location.search, window.location.origin)
  useEffect(() => { if (user && next) window.location.assign(next) }, [user, next])
  if (user === undefined || (user && next)) return <main className="login"><Brand />
    {error ? <div className="error" role="alert">{error}<button onClick={() => { setError(''); setAttempt(v => v + 1) }}>重试</button></div>
      : <p role="status">{next && user ? '正在继续授权…' : '正在读取账户…'}</p>}</main>
  return user ? <Console key={user.id} user={user} setSession={setUser} /> : <Login signedIn={setUser} />
}

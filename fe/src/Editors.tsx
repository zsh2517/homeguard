import { useState, type FormEvent } from 'react'
import { policyLabels, type Policy, type Role, type Site, type SiteInput, type User, type UserInput } from './api'

type Actions = { busy: boolean; close: () => void }

function FormActions({ busy, close }: Actions) {
  return <div className="actions"><button type="button" onClick={close} disabled={busy}>取消</button>
    <button className="primary" disabled={busy}>{busy ? '保存中…' : '保存'}</button></div>
}

export function UserEditor({ user, busy, save, close }: Actions & {
  user?: User
  save: (value: UserInput) => void
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const password = String(data.get('password') ?? '')
    save({
      username: String(data.get('username')).trim(),
      role: data.get('role') as Role,
      enabled: data.has('enabled'),
      ...(password && { password }),
    })
  }
  return <form className="editor" onSubmit={submit}>
    <h2>{user ? '编辑用户' : '新建用户'}</h2>
    <label>用户名<input autoFocus required name="username" autoComplete="off" defaultValue={user?.username} /></label>
    <label>{user ? '新密码（留空保留现有密码）' : '密码'}<input type="password" name="password" autoComplete="new-password" required={!user} /></label>
    <label>角色<select name="role" defaultValue={user?.role ?? 'user'}><option value="user">普通用户</option><option value="admin">管理员</option></select></label>
    <label className="toggle"><input type="checkbox" name="enabled" defaultChecked={user?.enabled ?? true} />启用账户</label>
    <FormActions busy={busy} close={close} />
  </form>
}

export function SiteEditor({ site, users, busy, save, close }: Actions & {
  site?: Site
  users: User[]
  save: (value: SiteInput) => void
}) {
  const [policy, setPolicy] = useState<Policy>(site?.policy ?? 'allowlist')
  const [upstream, setUpstream] = useState(site?.upstream_url ?? '')
  const [hostMode, setHostMode] = useState<SiteInput['upstream_host_mode']>(site?.upstream_host_mode ?? 'upstream')
  const https = /^https:\/\//i.test(upstream.trim())
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    save({
      name: String(data.get('name')).trim(),
      public_url: String(data.get('public_url')).trim(),
      upstream_url: upstream.trim(),
      upstream_host_mode: hostMode,
      upstream_host: hostMode === 'custom' ? String(data.get('upstream_host')).trim() : '',
      policy,
      enabled: data.has('enabled'),
      insecure_skip_verify: https && data.has('insecure_skip_verify'),
      allowed_user_ids: policy === 'allowlist' ? data.getAll('user_id').map(Number) : [],
    })
  }
  return <form className="editor" onSubmit={submit}>
    <h2>{site ? '编辑站点' : '新建站点'}</h2>
    <label>站点名称<input autoFocus name="name" required defaultValue={site?.name} /></label>
    <label>入口地址<input type="url" name="public_url" required placeholder="http://app.home.arpa" defaultValue={site?.public_url} /></label>
    <label>上游地址<input type="url" name="upstream_url" required placeholder="http://server:8080" value={upstream} onChange={e => setUpstream(e.target.value)} /></label>
    <label>回源 Host<select value={hostMode} onChange={e => setHostMode(e.target.value as SiteInput['upstream_host_mode'])} aria-describedby="host-mode-help">
      <option value="upstream">回源域名</option><option value="request">请求域名（保留原始 Host 和端口）</option><option value="custom">自定义 Host</option>
    </select></label>
    {hostMode === 'custom' && <label>自定义 Host<input required name="upstream_host" placeholder="app.internal:8443" defaultValue={site?.upstream_host} /></label>}
    <small id="host-mode-help">此设置控制转发给上游的 Host 请求头。连接地址和 HTTPS 证书校验域名均取自上游地址。</small>
    {https && <label className="toggle"><input type="checkbox" name="insecure_skip_verify" defaultChecked={site?.insecure_skip_verify} />跳过上游 TLS 证书校验</label>}
    <label>访问权限<select value={policy} onChange={e => setPolicy(e.target.value as Policy)}>
      {Object.entries(policyLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select></label>
    {policy === 'allowlist' && <fieldset><legend>允许访问的用户</legend>
      {users.length === 0 && <p>暂无用户可选。</p>}
      {users.map(user => <label className="toggle" key={user.id}><input type="checkbox" name="user_id" value={user.id}
        defaultChecked={(site?.allowed_user_ids ?? []).includes(user.id)} />{user.username}{!user.enabled && '（已停用）'}</label>)}
    </fieldset>}
    <label className="toggle"><input type="checkbox" name="enabled" defaultChecked={site?.enabled ?? true} />启用站点</label>
    <FormActions busy={busy} close={close} />
  </form>
}

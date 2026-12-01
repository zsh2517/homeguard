// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App } from './App'
import { authorizeContinuation } from './api'

const member = { id: 9, username: 'reader', role: 'user', enabled: true }
const admin = { ...member, id: 2, username: 'owner', role: 'admin' }
const response = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

test('普通用户登录后只读取自己的账户，退出后回到登录页', async () => {
  const fetcher = vi.fn(async (url: string, options: RequestInit) => {
    if (url === '/api/me') return response({ error: 'unauthorized' }, 401)
    if (url === '/api/login') {
      expect(JSON.parse(String(options.body))).toEqual({ username: 'reader', password: 'sample-pass' })
      return response(member)
    }
    if (url === '/api/logout') return new Response(null, { status: 204 })
    throw Error('不应请求管理接口')
  })
  vi.stubGlobal('fetch', fetcher)
  render(<App />)
  fireEvent.change(await screen.findByLabelText('用户名'), { target: { value: 'reader' } })
  fireEvent.change(screen.getByLabelText('密码'), { target: { value: 'sample-pass' } })
  fireEvent.click(screen.getByRole('button', { name: '登录' }))
  await screen.findByRole('heading', { name: '我的账户' })
  expect(screen.queryByRole('button', { name: '用户管理' })).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: '退出登录' }))
  await screen.findByRole('heading', { name: '账户登录' })
  expect(fetcher.mock.calls.map(([path]) => path)).toEqual(['/api/me', '/api/login', '/api/logout'])
})

test('管理员保存站点 ACL 与 HTTPS 证书校验选项', async () => {
  let saved: unknown
  vi.stubGlobal('fetch', async (url: string, options: RequestInit) => {
    if (url === '/api/me') return response(admin)
    if (url === '/api/users') return response([admin, member])
    if (url === '/api/sites' && options.method === 'POST') {
      saved = JSON.parse(String(options.body))
      return response(saved, 201)
    }
    return response([])
  })
  render(<App />)
  fireEvent.click(await screen.findByRole('button', { name: '新建站点' }))
  fireEvent.change(screen.getByLabelText('站点名称'), { target: { value: 'Docs' } })
  fireEvent.change(screen.getByLabelText('入口地址'), { target: { value: 'http://docs.home.arpa' } })
  fireEvent.change(screen.getByLabelText('上游地址'), { target: { value: 'https://docs.internal' } })
  const hostMode = screen.getByLabelText('回源 Host') as HTMLSelectElement
  expect(hostMode.value).toBe('upstream')
  fireEvent.change(hostMode, { target: { value: 'request' } })
  const tls = screen.getByLabelText('跳过上游 TLS 证书校验') as HTMLInputElement
  expect(tls.checked).toBe(false)
  fireEvent.click(tls)
  fireEvent.change(screen.getByLabelText('访问权限'), { target: { value: 'allowlist' } })
  fireEvent.click(screen.getByLabelText('reader'))
  fireEvent.click(screen.getByRole('button', { name: '保存' }))
  await waitFor(() => expect(saved).toEqual({ name: 'Docs', public_url: 'http://docs.home.arpa', upstream_url: 'https://docs.internal',
    allowed_user_ids: [9], enabled: true, policy: 'allowlist', insecure_skip_verify: true, upstream_host_mode: 'request', upstream_host: '' }))
})

test.each([
  { mode: 'request', host: '', nextMode: 'custom', nextHost: 'origin.internal:8443' },
  { mode: 'custom', host: 'legacy.internal', nextMode: 'upstream', nextHost: '' },
])('编辑站点从 $mode 切换到 $nextMode 并保存', async ({ mode, host, nextMode, nextHost }) => {
  const site = { id: 5, name: 'Docs', domain: 'docs.home.arpa', public_url: 'http://docs.home.arpa:8080',
    upstream_url: 'https://docs.internal', policy: 'public', enabled: true, insecure_skip_verify: false,
    allowed_user_ids: [], upstream_host_mode: mode, upstream_host: host }
  let saved: unknown
  vi.stubGlobal('fetch', async (url: string, options: RequestInit) => {
    if (url === '/api/me') return response(admin)
    if (url === '/api/users') return response([admin])
    if (url === '/api/sites/5' && options.method === 'PUT') {
      saved = JSON.parse(String(options.body))
      return response(saved)
    }
    return response([site])
  })
  render(<App />)
  fireEvent.click(await screen.findByRole('button', { name: '编辑' }))
  const hostMode = screen.getByLabelText('回源 Host') as HTMLSelectElement
  expect(hostMode.value).toBe(mode)
  if (mode === 'custom') expect((screen.getByLabelText('自定义 Host') as HTMLInputElement).value).toBe(host)
  fireEvent.change(hostMode, { target: { value: nextMode } })
  if (nextMode === 'custom') fireEvent.change(screen.getByLabelText('自定义 Host'), { target: { value: nextHost } })
  fireEvent.click(screen.getByRole('button', { name: '保存' }))
  await waitFor(() => expect(saved).toMatchObject({
    upstream_host_mode: nextMode, upstream_host: nextHost, upstream_url: 'https://docs.internal', insecure_skip_verify: false,
  }))
})

test('编辑用户时留空密码不会覆盖原密码', async () => {
  let saved: unknown
  vi.stubGlobal('fetch', async (url: string, options: RequestInit) => {
    if (url === '/api/me') return response(admin)
    if (url === '/api/users') return response([member])
    if (url === '/api/users/9' && options.method === 'PUT') {
      saved = JSON.parse(String(options.body))
      return response(member)
    }
    return response([])
  })
  render(<App />)
  await screen.findByRole('button', { name: '新建站点' })
  fireEvent.click(screen.getByRole('button', { name: '用户管理' }))
  fireEvent.click(screen.getByRole('button', { name: '编辑' }))
  fireEvent.click(screen.getByLabelText('启用账户'))
  fireEvent.click(screen.getByRole('button', { name: '保存' }))
  await waitFor(() => expect(saved).toEqual({ username: 'reader', role: 'user', enabled: false }))
})

test('登录后只允许续跳到同源的授权入口', () => {
  const origin = 'http://control.home.arpa'
  const next = (value: string) => authorizeContinuation('?' + new URLSearchParams({ continue: value }), origin)
  expect(next('/oidc/authorize?state=abc')).toBe('/oidc/authorize?state=abc')
  for (const value of ['https://elsewhere.example', '//elsewhere.example/oidc/authorize', '/api/users', '/oidc/authorize/../api/users?a']) {
    expect(next(value)).toBeNull()
  }
})

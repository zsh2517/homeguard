export type Role = 'admin' | 'user'
export type Policy = 'public' | 'authenticated' | 'allowlist'
export type User = { id: number; username: string; role: Role; enabled: boolean }
export type UserInput = Omit<User, 'id'> & { password?: string }
export type SiteInput = {
  name: string
  public_url: string
  upstream_url: string
  upstream_host_mode: 'upstream' | 'request' | 'custom'
  upstream_host: string
  enabled: boolean
  policy: Policy
  allowed_user_ids: number[]
  insecure_skip_verify: boolean
}
export type Site = SiteInput & { id: number; domain: string }

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch('/api/' + path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: method === 'GET' ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) {
    const detail = await response.json().catch(() => null)
    throw new ApiError(response.status, detail?.error || `请求失败（${response.status}）`)
  }
  if (response.status === 204) return undefined as T
  return response.json()
}

export function authorizeContinuation(search: string, origin: string): string | null {
  const path = new URLSearchParams(search).get('continue')
  if (!path?.startsWith('/oidc/authorize?')) return null
  const target = new URL(path, origin)
  return target.origin === origin && target.pathname === '/oidc/authorize'
    ? target.pathname + target.search
    : null
}

export const policyLabels: Record<Policy, string> = {
  public: '公开访问',
  authenticated: '已登录用户',
  allowlist: '指定用户',
}

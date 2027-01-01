// Derive both the ordered graph and the searchable table from one snapshot.
// Rows retain references to the original arrays; sorting a view cannot change a route.
const l4Model = (() => {
  const stages = {rules: '明文首包', tls: 'SNI / ALPN', inner: '卸载后首包', direct: 'TCP 直转'}
  const isWeb = rule => ['homeguard-http', 'homeguard-https'].includes(rule.action)
  const extensible = (node, listener) => {
    const p = node.Policy
    if (!p.http) return false
    if (listener.kind === 'http') return p.more_http && p.http === listener.address
    if (listener.kind === 'https') return p.more_https && p.https === listener.address
    return listener.kind === 'extra'
  }

  function matchesDomain(pattern, domain) {
    if (!pattern) return true
    if (pattern === '-') return !domain
    if (!pattern.startsWith('*.')) return pattern === domain
    return domain.includes('.') && domain.slice(domain.indexOf('.') + 1) === pattern.slice(2)
  }

  const hex = text => Array.from(new TextEncoder().encode(text), n => n.toString(16).padStart(2, '0')).join('')
  function prefix(feature) {
    if (feature?.kind === 'hex') return feature.value.toLowerCase()
    if (feature?.kind === 'text') return hex(feature.value)
    if (feature?.kind === 'socks5') return '05'
    return ''
  }
  const compatiblePrefix = (a, b) => a && b && (a.startsWith(b) || b.startsWith(a))

  // The engine supplies the exact HTTP method bytes and h2c preface.
  // Either side can be the shorter prefix, including a partial hex match.
  function httpFeatures(features, prefixes) {
    const result = new Set(['http'])
    const http = prefixes.map(hex)
    for (const f of features.values()) {
      const p = prefix(f)
      if (http.some(h => compatiblePrefix(p, h))) result.add(f.id)
    }
    return result
  }

  function overlaps(a, b, phase, node, features) {
    // A TLS client may offer two distinct protocols in the same list.
    // Inside TLS there is at most one negotiated protocol.
    if (phase === 'inner') {
      const compatible = rule => {
        const kind = isWeb(rule) ? 'http' : features.get(rule.feature)?.kind
        const actual = kind === 'http' ? ['-', 'h2', 'http/1.1'] : kind === 'socks5' ? ['-', 'socks5'] : []
        return actual.length ? actual.filter(id => !rule.alpn?.length || rule.alpn.includes(id)) : rule.alpn?.length ? rule.alpn : null
      }
      const left = compatible(a), right = compatible(b)
      if (left && right && !left.some(p => right.includes(p))) return false
    } else if (a.alpn?.length && b.alpn?.length) {
      if (a.alpn.includes('-') || b.alpn.includes('-')) {
        if (!a.alpn.some(p => b.alpn.includes(p))) return false
      }
    }
    if (phase === 'tls') {
      if (isWeb(a) || isWeb(b)) {
        const other = isWeb(a) ? b : a
        return node.Domains?.some(name => matchesDomain(other.sni, name))
      }
      return !a.sni || !b.sni || a.sni === b.sni || matchesDomain(a.sni, b.sni) || matchesDomain(b.sni, a.sni)
    }
    const key = r => isWeb(r) ? 'http' : r.feature
    if (!key(a) || !key(b) || key(a) === key(b)) return true
    if (key(a) === 'http') return node.httpFeatures?.has(key(b))
    if (key(b) === 'http') return node.httpFeatures?.has(key(a))
    return compatiblePrefix(prefix(features.get(key(a))), prefix(features.get(key(b))))
  }

  function condition(rule, phase, features) {
    if (rule.action === 'homeguard-https') return '本节点网站域名与别名'
    if (rule.action === 'homeguard-http') return 'HTTP'
    const parts = []
    if (phase === 'tls') parts.push(rule.sni === '-' ? '无 SNI' : rule.sni || '任意 SNI')
    if (rule.alpn?.length) {
      const title = phase === 'inner' ? '协商' : '提议'
      parts.push(rule.alpn[0] === '-' ? '无' + title + ' ALPN' : title + ' ' + rule.alpn.join(' / '))
    }
    if (rule.feature) parts.push(features.get(rule.feature)?.name || rule.feature)
    return parts.join(' · ') || '全部'
  }

  function action(rule, phase) {
    if (isWeb(rule)) return rule.action
    if (phase === 'tls' && rule.action === 'forward') return 'TLS 透传'
    const pre = rule.action === 'terminate' ? 'TLS 卸载 → ' : ''
    if (!rule.target) return pre + '再分流'
    if (!rule.target.tls) return pre + 'TCP 转发'
    return pre + (rule.target.insecure ? 'TLS（跳过校验）' : 'TLS 回源')
  }

  function build(node, listener, features) {
    const editable = extensible(node, listener)
    const rows = []
    const add = item => {
      const row = {node, listener, ...item}
      rows.push(row)
      return row
    }
    if (listener.direct) {
      const rule = {action: 'forward', target: listener.direct}
      const row = add({key: 'direct', stage: stages.direct, match: '不等待首包', action: action(rule), target: listener.direct, disabled: listener.disabled})
      return {rows, direct: row}
    }

    function group(owner, phase, parent) {
      const title = stages[phase], prefix = parent ? parent.key + '.' : ''
      const branch = parent ? 'TLS #' + parent.order + ' · ' + title : title
      const disabled = parent?.disabled || listener.disabled
      const scope = {owner, phase, branch, prefix, rules: [], fallbacks: []}
      const configured = owner[phase] || []

      for (const [i, rule] of configured.entries()) {
        const builtin = isWeb(rule)
        const permanent = !parent && rule.action === 'homeguard-' + listener.kind
        const featureOff = rule.feature && (!features.has(rule.feature) || features.get(rule.feature).disabled)
        const row = add({
          rule, owner, phase, stage: title, branch, key: prefix + phase + '.' + i, index: i, order: i + 1,
          match: condition(rule, phase, features), action: action(rule, phase), target: rule.target,
          disabled: disabled || rule.disabled || featureOff, builtin, permanent, featureOff
        })
        if (!row.disabled) {
          const earlier = scope.rules.find(prev => !prev.disabled && overlaps(prev.rule, rule, phase, node, features))
          if (earlier) row.warning = '可能被第 ' + earlier.order + ' 项优先接管'
          if (phase === 'rules' && listener.kind === 'http' && node.Policy.control === node.Policy.http) {
            if (builtin) row.warning = '与控制面共享端口，明文 HTTP 始终优先'
            else if (node.httpFeatures?.has(rule.feature)) row.warning = '共享端口保留明文 HTTP，前移此项也无法接管这些请求'
          }
        }
        scope.rules.push(row)
        if (rule.action === 'terminate' && !rule.target) row.inner = group(rule, 'inner', row)
      }

      const web = configured.some(r => !r.disabled && isWeb(r))
      function fallback(key, match, next, inherited) {
        const own = owner[key], target = own || inherited
        const tls = phase === 'tls', linked = !own && !!inherited
        const row = add({
          owner, phase, branch, key: prefix + key, fallback: key, stage: '回退', match, target,
          action: !target ? next : linked ? next : tls ? 'TLS 透传' : action({target}),
          disabled, builtin: key === 'http_url' || key === 'tls_fallback' && linked || key === 'no_sni' && web && !own, linked
        })
        scope.fallbacks.push(row)
      }
      const legacy = node.Fallback || {}
      if (phase === 'tls') {
        const inherited = web && legacy.https_addr && {address: legacy.https_addr, proxy: legacy.proxy_protocol}
        fallback('tls_fallback', 'SNI 未匹配', inherited ? '节点 HTTPS 透传' : '断开', inherited)
        fallback('no_sni', '无 SNI', web ? '内置 HTTPS 处理' : '断开')
      } else {
        if (phase === 'rules' && web) {
          fallback('http_url', 'HTTP 站点未命中', legacy.http_url ? '节点 HTTP 回退' : '返回 404', legacy.http_url && {address: legacy.http_url})
        }
        if (editable || parent || owner.unknown || owner.empty) {
          fallback('unknown', parent ? '卸载后协议未知' : '未知协议', '断开')
          fallback('empty', '无首包超时', owner.unknown ? '沿用未知协议回退' : '断开', owner.unknown)
        }
      }
      return scope
    }

    const groups = []
    for (const phase of ['rules', 'tls']) {
      if (editable || listener[phase]?.length || (phase === 'tls' && (listener.tls_fallback || listener.no_sni))) {
        groups.push(group(listener, phase))
      }
    }
    return {rows, groups}
  }

  // Saved but unauthorized paths remain read-only references. Do not
  // synthesize inherited fallback destinations or unconfigured placeholders.
  function pausedRows(node, listener, index, features) {
    return build(node, listener, features).rows
      .filter(row => !row.fallback || row.target && !row.linked)
      .map(row => ({...row, paused: true, key: 'paused.' + index + '.' + row.key, warning: ''}))
  }

  function allRows(nodes, features) {
    return nodes.flatMap(node => [
      ...(node.Config.listeners || []).flatMap(listener => build(node, listener, features).rows),
      ...(node.Paused || []).flatMap((l, index) => pausedRows(node, l, index, features))
    ])
  }

  function certRefs(row) {
    return [row.rule?.certificate, row.target?.client_cert, row.target?.trust].filter(Boolean)
  }

  function url(node, address, key) {
    const params = new URLSearchParams({listen: address})
    if (key) {
      params.set('position', key)
      params.set('revision', node.Revision)
    }
    return '/nodes/' + node.ID + '/settings?' + params + '#l4'
  }

  function nodeStatus(node) {
    if (!node.Policy.http) return [node.ReportedAt ? '节点版本不支持四层网关' : '未上报四层能力', 'badge-warn']
    if (node.Issue) return ['节点拒绝 · ' + node.Issue, 'badge-danger']
    if (node.Revision !== node.Applied) return ['已保存 v' + node.Revision + ' · 等待节点应用', 'badge-warn']
    if (!node.Online) return ['离线 · 上次应用 v' + node.Applied, '']
    return ['已生效 v' + node.Applied, 'badge-ok']
  }

  return {build, allRows, pausedRows, extensible, certRefs, nodeStatus, url, stages, httpFeatures}
})()

// The dialog only edits the selected position. Builders return readers so a
// cancelled dialog never mutates a listener or another TLS branch.
function l4Editor(root, state, changed, saveFeatures) {
  const dialog = root.querySelector('.l4-dialog')
  const form = dialog.querySelector('form')
  const fields = form.querySelector('[data-fields]')
  const error = form.querySelector('[role=alert]')
  const remove = form.querySelector('[data-delete]')
  const ok = form.querySelector('[type=submit]')
  let apply, erase, busy = false

  function element(tag, cls, text) {
    const e = document.createElement(tag)
    if (cls) e.className = cls
    if (text) e.textContent = text
    return e
  }
  function field(parent, title, input, full = false) {
    const label = element('label', full ? 'l4-wide' : '', title)
    label.append(input)
    parent.append(label)
    return input
  }
  function text(parent, title, value, hint, required = false, full = false) {
    const input = element('input')
    input.type = 'text'
    input.value = value || ''
    input.placeholder = hint || ''
    input.spellcheck = false
    input.required = required
    return field(parent, title, input, full)
  }
  function select(parent, title, choices, value, full) {
    const input = element('select')
    for (const [key, label, disabled] of choices) {
      const option = new Option(label, key)
      option.disabled = !!disabled
      input.add(option)
    }
    if (value != null) input.value = value
    return field(parent, title, input, full)
  }
  function check(parent, title, checked) {
    const label = element('label', 'toggle')
    const input = element('input')
    input.type = 'checkbox'
    input.checked = checked
    label.append(input, title)
    parent.append(label)
    return input
  }
  function section(parent, title) {
    const el = element('fieldset', 'l4-fields l4-wide')
    if (title) el.append(element('legend', '', title))
    parent.append(el)
    return el
  }
  function help(parent, text) {
    parent.append(element('p', 'help l4-wide', text))
  }
  function visible(el, show) {
    el.hidden = el.disabled = !show
  }
  function open(title, onApply, onDelete, saveText = '确定') {
    dialog.querySelector('h2').textContent = title
    error.hidden = true
    remove.hidden = !onDelete
    ok.textContent = saveText
    apply = onApply
    erase = onDelete
    dialog.showModal()
  }
  for (const close of dialog.querySelectorAll('[data-cancel]')) {
    close.addEventListener('click', () => { if (!busy) dialog.close() })
  }
  dialog.addEventListener('cancel', e => { if (busy) e.preventDefault() })
  // Escape should close the modal without collapsing the graph underneath.
  dialog.addEventListener('keydown', e => { if (e.key === 'Escape') e.stopPropagation() })
  async function run(action) {
    if (busy) return
    busy = ok.disabled = remove.disabled = true
    try {
      error.hidden = true
      if (await action() !== false) dialog.close()
    } catch (err) {
      error.hidden = false
      error.textContent = err.message
      error.scrollIntoView({block: 'nearest'})
    } finally {
      busy = ok.disabled = remove.disabled = false
    }
  }
  form.addEventListener('submit', e => {
    e.preventDefault()
    run(apply)
  })
  remove.addEventListener('click', () => {
    if (erase && confirm('确定删除此配置及其下的所有规则？')) run(erase)
  })

  const list = text => [...new Set(text.split(/[\s,，]+/).filter(Boolean))]
  function alpn(parent, label, value = []) {
    const holder = element('div', 'l4-wide')
    const input = text(holder, label, value.join(', '), '协议标识，多个用逗号分隔')
    const chips = element('div', 'l4-presets')
    for (const protocol of ['h2', 'http/1.1', 'mqtt', 'acme-tls/1']) {
      const button = element('button', '', protocol)
      button.type = 'button'
      button.addEventListener('click', () => {
        const items = list(input.value)
        if (!items.includes(protocol)) items.push(protocol)
        input.value = items.join(', ')
        input.focus()
      })
      chips.append(button)
    }
    holder.append(chips)
    parent.append(holder)
    return () => list(input.value)
  }
  function matchALPN(parent, layer, value) {
    const title = layer === 'tls' ? '客户端提议的 ALPN' : '实际协商的 ALPN'
    const mode = select(parent, title, [
      ['any', '不限制'], ['some', layer === 'tls' ? '列表包含任一指定协议' : '等于指定协议之一'],
      ['none', layer === 'tls' ? '客户端未声明' : '未协商出协议']
    ], value?.length ? (value[0] === '-' ? 'none' : 'some') : 'any')
    const custom = section(parent)
    const read = alpn(custom, '匹配协议', mode.value === 'some' ? value : [])
    const sync = () => visible(custom, mode.value === 'some')
    mode.addEventListener('change', sync)
    sync()
    return () => {
      if (mode.value === 'any') return []
      if (mode.value === 'none') return ['-']
      const values = read()
      if (values.length === 0 || values.includes('-')) throw Error('请填写要匹配的 ALPN 协议标识。')
      return values
    }
  }
  function certificate(parent, kind, id, label, empty) {
    const choices = [['', empty || '请选择证书']]
    for (const c of state.certificates) {
      if (c.Kind !== kind && !(kind === 'trust' && c.Kind === 'ca')) continue
      let reason = ''
      if (!c.Usable) reason = '不可用'
      else if (kind !== 'trust' && !c.HasKey) reason = '无私钥'
      else if (c.Wildcard && !c.NodeIDs?.includes(state.node.ID)) reason = '节点未获授权'
      else if (kind !== 'trust' && !state.node.Policy.secure) reason = '节点链路不支持私钥下发'
      choices.push([String(c.ID), c.Name + ' #' + c.ID + (reason ? ' · ' + reason : ''), reason])
    }
    if (id && !choices.some(c => c[0] === id)) choices.push([id, '#' + id + ' · 不可用', true])
    const el = select(parent, label, choices, id || '')
    el.required = !empty
    return el
  }
  const protocols = [['', '关闭'], ['v1', 'v1 · 文本'], ['v2', 'v2 · 二进制']]
  function target(parent, value = {}) {
    const panel = section(parent, '上游')
    const address = text(panel, '上游地址', value.address, 'host:port 或 [IPv6]:port', true)
    const proxy = select(panel, '出站 PROXY protocol', protocols, value.proxy)
    const rawNote = element('p', 'help l4-wide', '原始 TLS 交给上游握手。')
    const options = section(panel)
    panel.append(rawNote)
    const tls = check(options, '新建回源 TLS', !!value.tls)
    const secure = section(options)
    const server = text(secure, '上游 ServerName', value.server_name, '默认使用上游主机名')
    const client = certificate(secure, 'client', value.client_cert, '客户端证书', '不提供')
    const send = alpn(secure, '回源 ALPN', value.alpn)
    const trust = certificate(secure, 'trust', value.trust, '信任证书 / CA', '系统信任库')
    const skip = check(secure, '忽略上游证书校验错误', !!value.insecure)
    skip.parentElement.classList.add('danger')
    const warning = element('p', 'help danger l4-wide', '仅此上游会跳过服务端身份校验。')
    secure.append(warning)
    const sync = () => {
      visible(secure, tls.checked)
      trust.disabled = skip.checked
      warning.hidden = !skip.checked
    }
    tls.addEventListener('change', sync)
    skip.addEventListener('change', sync)
    sync()
    return {
      show(enable, raw = false) {
        visible(panel, enable)
        visible(options, !raw)
        rawNote.hidden = !raw
      },
      read() {
        const result = {address: address.value.trim(), proxy: proxy.value}
        if (!result.address) throw Error('请填写上游地址。')
        if (!options.hidden && tls.checked) {
          Object.assign(result, {tls: true, server_name: server.value.trim(), alpn: send(),
            client_cert: client.value, trust: skip.checked ? '' : trust.value, insecure: skip.checked})
        }
        return result
      }
    }
  }

  function listener(original) {
    fields.replaceChildren()
    const node = state.node, item = original || {kind: 'extra'}
    const extra = item.kind === 'extra', listeners = node.Config.listeners
    const addr = text(fields, '监听地址', item.address, ':8080 或 [::1]:8080', true)
    addr.disabled = !extra
    const mode = select(fields, '入口模式', [['split', '协议分流'], ['direct', 'TCP 直转 · 立即连接']], item.direct ? 'direct' : 'split')
    mode.disabled = !extra
    if (extra) help(fields, '本机授权端口 ' + node.Policy.allowed_ports + '，内置及控制面端口除外。')
    const timeout = text(fields, '首包等待时间（毫秒）', item.wait_ms, '默认 3000')
    Object.assign(timeout, {type: 'number', min: '50', max: '60000'})
    const proxy = select(fields, '入站 PROXY protocol', [...protocols, ['auto', '自动识别 v1 / v2']], item.proxy)
    const sources = section(fields)
    const trusted = text(sources, '可信前置来源', item.trusted?.join(', '), 'IP 或 CIDR，多个用逗号分隔', true, true)
    const direct = target(fields, item.direct)
    const enabled = check(fields, '启用监听器', !item.disabled)
    enabled.disabled = !extra
    const sync = () => {
      visible(sources, !!proxy.value)
      direct.show(mode.value === 'direct')
      timeout.parentElement.hidden = timeout.disabled = mode.value === 'direct' && !proxy.value
    }
    proxy.addEventListener('change', sync)
    mode.addEventListener('change', sync)
    sync()

    open(original ? '监听器设置' : '新增监听器', () => {
      const address = addr.value.trim()
      if (extra) {
        const parsed = /^(\[[^\]]+\]|[\d.]*)\:(\d+)$/.exec(address)
        if (!parsed) throw Error('监听地址请使用 IP 和端口，主机可留空。')
        const port = Number(parsed[2])
        const allowed = node.Policy.allowed_ports.split(',').some(part => {
          const [a, b = a] = part.split('-').map(Number)
          return a <= port && port <= b
        })
        const reserved = [node.Policy.http, node.Policy.https, node.Policy.control, ...listeners.filter(l => l !== original).map(l => l.address)]
        if (!port || !allowed || reserved.some(s => s && Number(s.split(':').pop()) === port)) throw Error('该端口未授权、已配置或被本机保留。')
      }
      const update = {kind: item.kind, address, proxy: proxy.value, trusted: proxy.value ? list(trusted.value) : [],
        wait_ms: timeout.disabled ? 0 : Number(timeout.value), disabled: !enabled.checked}
      if (mode.value === 'direct') {
        update.direct = direct.read()
        if (!item.direct && (item.rules?.length || item.tls?.length || item.unknown || item.empty || item.tls_fallback || item.no_sni) &&
            !confirm('改为直接转发将清除当前监听器的分流规则和回退。继续吗？')) return false
      } else if (!item.direct) {
        for (const key of ['rules', 'tls', 'unknown', 'empty', 'tls_fallback', 'no_sni']) {
          if (item[key]) update[key] = item[key]
        }
      } else if (!confirm('切换为分流会移除当前直转目标。继续吗？')) return false
      if (original) listeners.splice(listeners.indexOf(original), 1, update)
      else listeners.push(update)
      state.address = address
      changed('listener')
    }, extra && original ? () => {
      listeners.splice(listeners.indexOf(original), 1)
      state.address = ''
      changed()
    } : null)
  }

  function fallback(row) {
    fields.replaceChildren()
    const old = row.owner[row.fallback]
    const upstream = target(fields, old)
    upstream.show(true, row.phase === 'tls')
    if (row.fallback === 'empty') help(fields, '没有收到任何业务字节时使用。删除后沿用该层的未知协议回退。')
    if (row.fallback === 'tls_fallback') help(fields, '本端口优先使用此目标。删除后，已启用内置 HTTPS 的端口沿用节点回退。')
    open(row.branch + ' · ' + row.match, () => {
      row.owner[row.fallback] = upstream.read()
      changed(row.key)
    }, old ? () => {
      delete row.owner[row.fallback]
      changed(row.key)
    } : null)
  }

  function rule(scope, row) {
    fields.replaceChildren()
    const layer = scope.phase, tls = layer === 'tls', inner = layer === 'inner'
    const builtin = tls ? 'homeguard-https' : 'homeguard-http'
    const existing = scope.owner[layer] || []
    const canAddWeb = !existing.some(r => r.action === builtin && r !== row?.rule)
    const old = row?.rule || {}
    const actions = [['forward', tls ? 'TLS 透传' : '转发到上游']]
    if (tls) actions.push(['terminate', 'TLS 卸载'])
    if (canAddWeb) actions.push([builtin, builtin + ' · 网站处理器'])
    const route = select(fields, '处理动作', actions, old.action)
    route.disabled = !!row?.permanent
    const name = text(fields, '规则名称（可选）', old.name, '便于定位的名称')
    name.maxLength = 120
    const cond = section(fields, '匹配条件')
    let feature, sniMode, domain, readALPN
    if (tls) {
      sniMode = select(cond, 'SNI', [['domain', '域名'], ['any', '任意'], ['none', '无 SNI']],
        !row ? 'domain' : old.sni === '-' ? 'none' : old.sni ? 'domain' : 'any')
      domain = text(cond, '匹配域名', old.sni === '-' ? '' : old.sni, 'app.example.com 或 *.example.com', true)
      const sync = () => { domain.parentElement.hidden = domain.disabled = sniMode.value !== 'domain' }
      sniMode.addEventListener('change', sync)
      sync()
    } else {
      const choices = [['', inner ? '仅按协商结果匹配' : '请选择特征']]
      for (const f of state.features.values()) choices.push([f.id, f.name + (f.disabled ? ' · 已停用' : ''), f.disabled && f.id !== old.feature])
      feature = select(cond, '首包特征', choices, old.feature)
      feature.required = !inner
      if (!inner) {
        const link = element('a', 'row-link', '管理首包特征 ↗')
        link.href = '/l4/features'
        link.target = '_blank'
        link.rel = 'noopener'
        cond.append(link)
      }
    }
    if (inner || tls) readALPN = matchALPN(cond, layer, old.alpn)
    const unload = section(fields, '入站 TLS')
    const cert = certificate(unload, 'server', old.certificate, '服务器证书')
    const mode = select(unload, '卸载后', [['split', '应用分流'], ['fixed', '固定上游']], old.target && old.action === 'terminate' ? 'fixed' : 'split')
    const negotiate = alpn(unload, '服务端支持的 ALPN（按协商顺序）', old.negotiate)
    if (!state.node.Policy.secure) help(unload, '节点需通过 HTTPS 或本机回环连接控制面才能获取私钥。')
    if (cert.options.length < 2) help(unload, '请先在证书管理中添加服务器证书。')
    const upstream = target(fields, old.target)
    const enabled = check(fields, '启用规则', !old.disabled)
    enabled.disabled = !!row?.permanent
    const sync = () => {
      visible(cond, route.value !== builtin)
      visible(unload, route.value === 'terminate')
      upstream.show(route.value === 'forward' || (route.value === 'terminate' && mode.value === 'fixed'), tls && route.value === 'forward')
    }
    route.addEventListener('change', sync)
    mode.addEventListener('change', sync)
    sync()
    open((row ? '编辑' : '新增') + ' · ' + scope.branch, () => {
      const value = {action: route.value, name: name.value.trim(), disabled: !enabled.checked}
      const nested = value.action === 'terminate' && mode.value === 'split'
      if (!nested && (old.inner?.length || old.unknown || old.empty) && !confirm('切换动作会移除该分支的全部卸载后规则及回退。继续吗？')) return false
      if (value.action !== builtin) {
        if (tls) {
          value.sni = sniMode.value === 'none' ? '-' : sniMode.value === 'domain' ? domain.value.trim().toLowerCase().replace(/\.$/, '') : ''
          if (sniMode.value === 'domain' && (!value.sni || value.sni === '-')) throw Error('请填写有效的 SNI 域名。')
        } else value.feature = feature.value
        if (readALPN) value.alpn = readALPN()
        if (inner && !value.feature && !value.alpn.length) throw Error('请至少选择首包特征或指定实际协商的 ALPN。')
        if (value.action === 'terminate') {
          value.certificate = cert.value
          value.negotiate = negotiate()
        }
        if (nested) Object.assign(value, {inner: old.inner || [], unknown: old.unknown, empty: old.empty})
        else value.target = upstream.read()
      }
      const index = row ? row.index : existing.length
      existing[index] = value
      scope.owner[layer] = existing
      changed(scope.prefix + layer + '.' + index)
    }, row && !row.permanent ? () => {
      existing.splice(row.index, 1)
      changed(scope.prefix + layer)
    } : null)
  }

  function feature(item, count) {
    fields.replaceChildren()
    const builtin = item && ['socks5', 'http'].includes(item.id)
    const name = text(fields, '特征名称', item?.name, '例如 SSH', true)
    name.maxLength = 120
    const kind = select(fields, '识别方式', builtin ? [[item.kind, '内置 · ' + item.kind.toUpperCase()]] : [['hex', '十六进制前缀'], ['text', '文本前缀']], item?.kind)
    kind.disabled = builtin
    const content = builtin ? null : field(fields, '匹配内容', element('textarea'), true)
    if (content) {
      content.value = item?.value || ''
      content.rows = 3
      content.required = true
      content.spellcheck = false
      const hint = () => { content.placeholder = kind.value === 'hex' ? '例如 53 53 48 2D' : '例如 SSH-，保留空白字符' }
      hint()
      kind.addEventListener('change', hint)
    }
    const enabled = check(fields, '启用特征', !item?.disabled)
    if (item?.id === 'http') help(fields, '此开关仅影响引用该特征的转发规则。内置网站处理器独立识别 HTTP。')
    if (count) help(fields, count + ' 处规则正在引用。修改会影响这些规则，删除前需先解除引用。')
    open(item ? '编辑首包特征' : '新增首包特征', () => {
      let value = content?.value || ''
      if (kind.value === 'hex') {
        value = value.replace(/\s/g, '').toLowerCase()
        if (!/^(?:[0-9a-f]{2})+$/.test(value)) throw Error('请填写完整的十六进制字节。')
      }
      const id = item?.id || 'f_' + Array.from(crypto.getRandomValues(new Uint8Array(10)), n => n.toString(16).padStart(2, '0')).join('')
      const updated = new Map(state.features)
      updated.set(id, {id, name: name.value.trim(), kind: kind.value, value, disabled: !enabled.checked})
      return saveFeatures([...updated.values()])
    }, item && !builtin && !count ? () => saveFeatures([...state.features.values()].filter(f => f.id !== item.id)) : null, '保存特征')
  }

  return {listener, rule, fallback, feature}
}

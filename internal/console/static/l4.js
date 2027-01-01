// Node processing graph, flat route list and global first-byte features.

(() => {
  const root = document.querySelector('[data-l4]')
  if (!root) return
  const get = q => root.querySelector(q)
  const graph = root.dataset.l4 === 'graph'
  const featuresPage = root.dataset.l4 === 'features'
  const nodeSelect = get('[data-node-select]')
  const listenerSelect = get('[data-listener]')
  const saveForm = get('[data-l4-save]')
  const discardPaused = get('[data-discard-paused]')
  const message = get('.l4-message')
  const params = new URLSearchParams(location.search)
  const state = {nodes: [], node: null, features: new Map(), certificates: [], address: params.get('listen')}
  const editor = l4Editor(root, state, changed, saveFeatures)
  let dirty = false, loaded = false, fetching = false, saved = null

  function el(tag, cls, text) {
    const e = document.createElement(tag)
    if (cls) e.className = cls
    if (text != null) e.textContent = text
    return e
  }
  function button(text, callback, cls = 'button') {
    const e = el('button', cls, text)
    e.type = 'button'
    e.addEventListener('click', callback)
    return e
  }
  function link(title, url) {
    const a = el('a', 'row-link', title)
    a.href = url
    return a
  }
  function status(node) {
    const [text, cls] = l4Model.nodeStatus(node)
    return el('span', 'l4-status badge ' + cls, text)
  }
  function announce(text, success = false) {
    message.hidden = !text
    message.textContent = text
    message.className = 'l4-message ' + (success ? 'notice' : 'error')
    message.setAttribute('role', success ? 'status' : 'alert')
  }

  async function request(path, body) {
    const response = await fetch(path, {cache: 'no-store', method: body ? 'POST' : 'GET', body})
    if (response.redirected) throw Error('登录已过期，请刷新并重新登录。')
    if (!response.ok) throw Error((await response.text()).trim() || '请求失败')
    return response
  }
  function post(revision, value) {
    const body = new URLSearchParams({csrf_token: saveForm.elements.csrf_token.value, revision, config: JSON.stringify(value)})
    if (graph && state.node.Paused?.length && discardPaused.checked) body.set('discard_paused', '1')
    return request(saveForm.action, body)
  }
  async function saveFeatures(features) {
    await post(state.featureRevision, features)
    await load('首包特征已保存。')
  }
  function setDirty(value) {
    dirty = value
    if (!value) discardPaused.checked = false
    const submit = get('.l4-commit [type=submit]')
    submit.classList.toggle('danger', discardPaused.checked)
    submit.textContent = discardPaused.checked ? '保存并清除已暂停配置' : '保存链路'
    saveForm.toggleAttribute('data-list-changed', value)
    get('.l4-commit').hidden = !value
  }
  function fillSelect(select, items, selected = '') {
    select.replaceChildren()
    for (const [value, text] of items) select.add(new Option(text, value))
    select.value = selected
    if (select.selectedIndex === -1 && select.options.length) select.selectedIndex = 0
  }

  async function load(notice) {
    if (fetching) return
    fetching = true
    root.setAttribute('aria-busy', 'true')
    const region = get('.l4-body')
    if (region) region.inert = true
    get('[data-refresh]').disabled = true
    try {
      const data = await (await request('/l4/config')).json()
      state.features = new Map((data.Features || []).map(f => [f.id, f]))
      const httpFeatures = l4Model.httpFeatures(state.features, data.HTTPPrefixes || [])
      state.nodes = (data.Nodes || []).map(n => ({...n, httpFeatures}))
      state.featureRevision = data.FeatureRevision
      state.certificates = data.Certificates || []
      const choices = state.nodes.map(n => [String(n.ID), n.Name])
      announce(notice, true)
      if (graph) {
        state.node = state.nodes.find(n => String(n.ID) === root.dataset.node)
        if (!state.node) throw Error('节点已移除。')
        state.node.Config.listeners ||= []
        saved = structuredClone(state.node.Config)
        fillSelect(nodeSelect, choices, root.dataset.node)
        setDirty(false)
        showPaused()
        draw()
        if (!loaded && params.has('position')) {
          const source = params.get('position').startsWith('paused.') ? state.node.Paused : state.node.Config.listeners
          const listener = source?.find(l => l.address === params.get('listen'))
          if (!listener || params.get('revision') !== String(state.node.Revision)) {
            announce('规则已更新，请重新从列表定位。')
          } else focusItem(params.get('position'))
        }
      } else {
        if (featuresPage) get('[data-add-feature]').disabled = false
        else fillSelect(nodeSelect, [['', '全部节点'], ...choices], loaded ? nodeSelect.value : params.get('node_id'))
        table()
      }
      loaded = true
    } catch (err) {
      announce((notice || '') + err.message)
      if (!loaded && !graph) get('[data-empty]').textContent = '请刷新重试。'
    } finally {
      if (region) region.inert = false
      get('[data-refresh]').disabled = false
      root.removeAttribute('aria-busy')
      fetching = false
    }
  }

  function focusItem(key) {
    // Positions come from deep links; don't interpolate them into a selector.
    const found = [...root.querySelectorAll('[data-position]')].find(x => x.dataset.position === key)
    if (!found) return
    for (let p = found; p; p = p.parentElement) if (p.tagName === 'DETAILS') p.open = true
    found.classList.add('l4-highlight')
    found.scrollIntoView({block: 'center'})
    found.querySelector('button:not(:disabled),a')?.focus({preventScroll: true})
  }
  function changed(key) {
    setDirty(true)
    announce('')
    draw()
    if (key) focusItem(key)
  }
  function targetText(row) {
    const t = row.target
    if (!t) return ''
    const tags = []
    if (t.proxy) tags.push('PROXY ' + t.proxy)
    if (t.tls && t.server_name) tags.push('SNI ' + t.server_name)
    if (t.tls && t.alpn?.length) tags.push(t.alpn.join(' / '))
    return [t.address, ...tags].join(' · ')
  }
  function orderButton(scope, row, delta) {
    const arr = scope.owner[scope.phase]
    const dest = row.index + delta
    const b = button(delta < 0 ? '↑' : '↓', () => {
      const moved = arr.splice(row.index, 1)[0]
      arr.splice(dest, 0, moved)
      changed(scope.prefix + scope.phase + '.' + dest)
    }, 'l4-move')
    b.title = delta < 0 ? '上移' : '下移'
    b.setAttribute('aria-label', b.title + '第 ' + row.order + ' 项')
    b.disabled = dest < 0 || dest >= arr.length
    return b
  }
  function ruleCard(scope, row, editable) {
    const wrap = el('li', 'l4-rule')
    wrap.dataset.position = row.key
    const line = el('div', 'l4-line')
    line.append(el('span', 'l4-index', row.order))
    const body = editable ? button('', () => editor.rule(scope, row), 'l4-content') : el('div', 'l4-content')
    if (editable) body.title = '编辑规则'
    const name = row.rule.name
    const first = el('span', 'l4-match', name ? name + ' · ' + row.match : row.match)
    if (row.permanent) first.append(el('span', 'badge', '不可删除'))
    if (!editable) first.append(el('span', 'badge', '固定顺序'))
    if (row.disabled) first.append(el('span', 'badge', row.featureOff ? '特征已停用' : '已停用'))
    body.append(first, el('span', 'l4-action', row.action))
    if (row.target) body.append(el('span', 'l4-address', targetText(row)))
    if (row.rule.certificate) {
      const cert = state.certificates.find(c => String(c.ID) === row.rule.certificate)
      const detail = ['证书 ' + (cert?.Name || '#' + row.rule.certificate)]
      if (row.rule.negotiate?.length) detail.push('协商 ' + row.rule.negotiate.join(' / '))
      body.append(el('span', 'l4-address', detail.join(' · ')))
    }
    if (row.warning) body.append(el('span', 'l4-warning', row.warning))
    line.append(body)
    if (editable) {
      const controls = el('div', 'l4-rule-tools')
      controls.append(button('编辑', () => editor.rule(scope, row), 'row-link'))
      if (scope.rules.length > 1) controls.append(orderButton(scope, row, -1), orderButton(scope, row, 1))
      line.append(controls)
    }
    wrap.append(line)
    if (row.inner) wrap.append(groupPanel(row.inner, editable))
    return wrap
  }

  function fallbackCard(row, editable) {
    const box = el('div', 'l4-fallback')
    box.dataset.position = row.key
    const edit = editable && row.fallback !== 'http_url'
    const body = edit ? button('', () => editor.fallback(row), 'l4-content') : el('div', 'l4-content')
    body.append(el('strong', '', row.match), el('span', 'l4-address', row.action + (row.target ? ' → ' + targetText(row) : '')))
    box.append(body)
    if (row.fallback === 'http_url' || (row.fallback === 'tls_fallback' && (!editable || row.linked))) {
      box.append(link('节点回退', '#fallback'))
    }
    if (edit) box.append(button(row.owner[row.fallback] ? '编辑' : '＋ 设置', () => editor.fallback(row), 'row-link'))
    return box
  }

  function groupPanel(scope, editable) {
    const nested = scope.phase === 'inner'
    const section = el('section', 'l4-stage l4-' + scope.phase)
    section.dataset.position = scope.prefix + scope.phase
    const head = el('div', 'l4-stage-head')
    const label = l4Model.stages[scope.phase]
    const add = () => editor.rule(scope)
    const heading = el('h3')
    heading.append(editable ? button(label, add, 'l4-stage-name') : label)
    head.append(heading)
    if (editable) {
      const create = button('＋ 新增', add, 'row-link')
      create.setAttribute('aria-label', '新增' + label + '规则')
      head.append(create)
    }
    section.append(head)
    const rules = el('ol', 'l4-order')
    for (const row of scope.rules) rules.append(ruleCard(scope, row, editable))
    if (!scope.rules.length) rules.append(el('li', 'l4-none', '尚无规则'))
    section.append(rules)
    if (scope.fallbacks.length) {
      section.append(el('div', 'l4-otherwise', nested ? '本分支未命中' : '未命中或等待超时'))
      for (const row of scope.fallbacks) section.append(fallbackCard(row, editable))
    }
    return section
  }

  function showPaused() {
    const node = state.node
    const list = get('[data-paused-list]')
    list.replaceChildren()
    get('.l4-paused').hidden = !node.Paused?.length
    for (const [i, listener] of (node.Paused || []).entries()) {
      const details = el('details')
      const rows = l4Model.pausedRows(node, listener, i, state.features)
      const tags = [listener.address, rows.length + ' 项']
      if (listener.proxy) tags.push('入站 PROXY ' + listener.proxy)
      details.append(el('summary', '', tags.join(' · ')))
      for (const row of rows) {
        const certs = l4Model.certRefs(row)
        const fields = [row.branch || row.stage, row.rule?.name, row.match, row.action, targetText(row)]
        if (certs.length) fields.push('证书 #' + certs.join(' / #'))
        const item = el('div', '', fields.filter(Boolean).join(' · '))
        item.dataset.position = row.key
        details.append(item)
      }
      list.append(details)
    }
  }

  function draw() {
    const node = state.node, policy = node.Policy
    const listeners = node.Config.listeners
    const current = listeners.find(l => l.address === state.address) || listeners[0]
    state.address = current?.address || ''
    fillSelect(listenerSelect, listeners.map(l => [l.address, l.address + (l.kind === 'extra' ? '' : ' · ' + l.kind.toUpperCase()) + (l.disabled ? '（停用）' : '')]), state.address)
    listenerSelect.disabled = !current
    const add = get('[data-add-listener]')
    add.disabled = !policy.http || !policy.allowed_ports
    const report = get('[data-state]')
    report.replaceChildren(status(node))
    if (policy.http) {
      report.append(el('span', '', '额外端口 ' + (policy.allowed_ports || '未授权 · gateway.allowed_ports')))
    }
    const content = get('[data-graph]')
    content.replaceChildren()
    if (!policy.http || !current) {
      content.append(el('p', 'help', '等待节点上报监听地址和本机授权。旧版节点仍可使用原网站网关。'))
      return
    }
    const editable = l4Model.extensible(node, current)
    const graph = l4Model.build(node, current, state.features)
    const inlet = el('div', 'l4-inlet')
    inlet.dataset.position = 'listener'
    const entry = el('div')
    const tags = ['TCP ' + current.address]
    if (current.kind !== 'extra') tags.push('内置监听')
    if (current.disabled) tags.push('已停用')
    if (current.proxy) tags.push('入站 PROXY ' + current.proxy)
    if (!current.direct && editable) tags.push('等待 ' + (current.wait_ms || 3000) + ' ms')
    entry.append(el('strong', '', tags.join(' · ')))
    if (current.trusted?.length) entry.append(el('div', 'help', '可信来源 ' + current.trusted.join(', ')))
    if (editable && current.kind === 'http' && policy.http === policy.control) {
      entry.append(el('div', 'l4-warning', '此端口与控制面共享。明文 HTTP（含 HTTP/2 和 gRPC）优先交给控制面与网站。即使排在前面，GET 等文本或十六进制前缀也无法接管这些请求。'))
    }
    if (editable) {
      entry.append(el('div', 'help', 'TLS 控制域保留。其余规则自上而下，命中后停止匹配。'))
    } else {
      entry.append(el('div', 'help', '固定入口。要增加分流，在本机开启 gateway.' + current.kind + '_port_more_protocol。'))
    }
    inlet.append(entry)
    if (editable) inlet.append(button('监听器设置', () => editor.listener(current)))
    content.append(inlet)
    if (graph.direct) {
      const direct = button('', () => editor.listener(current), 'l4-direct')
      direct.dataset.position = 'direct'
      direct.append(el('strong', '', 'TCP 直转 · 不等待首包'), el('span', 'l4-address', graph.direct.action + ' → ' + targetText(graph.direct)))
      content.append(direct)
    } else {
      const split = el('div', 'l4-branches')
      for (const scope of graph.groups) split.append(groupPanel(scope, editable))
      content.append(split)
    }
    if (!node.Paused?.length && !editable) content.append(el('p', 'help', '未获授权的已保存路径暂停，恢复本地授权后重新生效。'))
  }

  // Sort only projected rows. The graph always uses the original node order.
  let sortIndex = -1, direction = 1
  const featureKind = f => ({text: '文本前缀', hex: '十六进制前缀', socks5: 'SOCKS5', http: 'HTTP'})[f.kind]
  const routeLabel = row => row.node.Name + ' · ' + row.listener.address + ' · ' + (row.branch || row.stage) + ' #' + row.order + (row.paused ? '（已暂停）' : '')
  const routeURL = row => l4Model.url(row.node, row.listener.address, row.key)
  const filtered = (selector, value) => {
    const el = get(selector)
    return !el?.value || el.value === String(value)
  }

  function routeRecord(row) {
    const dest = targetText(row)
    const config = row.rule?.name ? row.rule.name + ' · ' + row.match : row.match
    const statusLabel = row.paused ? '已暂停' : row.disabled ? '已停用' : row.fallback && !row.target ? '未配置' : '已启用'
    const type = row.builtin ? '内置' : '自定义'
    const title = row.branch || row.stage
    const cells = [row.node.Name, row.listener.address, title, row.order || '—', config, row.action, dest || '—', statusLabel, type]
    const certs = l4Model.certRefs(row)
    return {
      cells,
      show: () => filtered('[data-node-select]', row.node.ID) && filtered('[data-stage]', row.stage) &&
        (!params.get('cert_id') || certs.includes(params.get('cert_id'))),
      render: i => {
        switch (i) {
          case 0: {
            const name = el('div', 'l4-cell', cells[i])
            name.append(status(row.node))
            return name
          }
          case 4: {
            const match = el('div', 'l4-cell', config)
            if (row.warning) match.append(el('span', 'l4-warning', row.warning))
            return match
          }
          case 5: {
            const action = el('div', 'l4-cell', row.action)
            if (certs.length) action.append(el('small', '', '证书 #' + certs.join(' / #')))
            return action
          }
          case 7: return el('span', statusLabel === '已启用' ? 'badge badge-ok' : 'badge', statusLabel)
          case 9: return link('定位', routeURL(row))
          default: return cells[i]
        }
      }
    }
  }
  function featureRecord(item, refs) {
    const builtin = ['socks5', 'http'].includes(item.kind)
    const label = builtin ? '内置' : '自定义'
    const description = item.value || (item.kind === 'http' ? 'HTTP 请求行 / HTTP/2 前言' : 'SOCKS5 客户端问候')
    const cells = [item.name, featureKind(item), description, refs.length, item.disabled ? '已停用' : '已启用', label]
    return {
      cells,
      search: refs.map(routeLabel).join(' '),
      render: i => {
        switch (i) {
          case 2: return el('code', 'l4-bytes', description)
          case 3: {
            if (!refs.length) return '无'
            const details = el('details', 'l4-refs')
            details.append(el('summary', '', refs.length + ' 处引用'))
            for (const ref of refs) details.append(link(routeLabel(ref), routeURL(ref)))
            return details
          }
          case 4: return el('span', item.disabled ? 'badge' : 'badge badge-ok', cells[i])
          case 6: return button('编辑', () => editor.feature(item, refs.length))
          default: return cells[i]
        }
      }
    }
  }
  let records = []
  const columns = featuresPage
    ? ['特征名称', '识别方式', '匹配内容', '引用位置', '状态', '类型', '操作']
    : ['节点', '监听地址', '分支', '顺序', '匹配条件', '处理动作', '上游', '状态', '类型', '操作']

  function table() {
    const rows = l4Model.allRows(state.nodes, state.features)
    if (featuresPage) {
      const refs = new Map()
      for (const row of rows) {
        if (!row.rule?.feature) continue
        const id = row.rule.feature
        if (!refs.has(id)) refs.set(id, [])
        refs.get(id).push(row)
      }
      records = [...state.features.values()].map(f => featureRecord(f, refs.get(f.id) || []))
    } else records = rows.map(routeRecord)
    renderTable()
  }
  function renderTable() {
    const header = get('thead tr'), body = get('tbody')
    header.replaceChildren()
    for (const [i, label] of columns.entries()) {
      const th = el('th')
      th.scope = 'col'
      if (i === columns.length - 1) th.textContent = label
      else {
        const active = i === sortIndex
        if (active) th.setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending')
        const sort = button(label + (active ? direction === 1 ? ' ↑' : ' ↓' : ''), () => {
          direction = active ? -direction : 1
          sortIndex = i
          renderTable()
          header.cells[i].querySelector('button').focus()
        }, 'l4-sort')
        sort.title = '按' + label + '排序'
        th.append(sort)
      }
      header.append(th)
    }
    const q = get('[data-search]').value.trim().toLowerCase()
    const matches = records.filter(r => (!r.show || r.show()) &&
      filtered('[data-status]', r.cells.at(-2)) && filtered('[data-builtin]', r.cells.at(-1)) &&
      (!q || (r.cells.join(' ') + ' ' + (r.search || '')).toLowerCase().includes(q)))
    if (sortIndex >= 0) {
      const {compare} = new Intl.Collator('zh-CN', {numeric: true})
      matches.sort((a, b) => direction * compare(a.cells[sortIndex], b.cells[sortIndex]))
    }
    const fragment = document.createDocumentFragment()
    for (const row of matches) {
      const tr = el('tr')
      for (const [i, label] of columns.entries()) {
        const td = el('td')
        if (i > 0 && i < columns.length - 1) td.dataset.label = label
        td.append(row.render(i))
        tr.append(td)
      }
      fragment.append(tr)
    }
    body.replaceChildren(fragment)
    const count = get('output')
    const cert = params.get('cert_id')
    count.textContent = (cert && !featuresPage ? '证书 #' + cert + ' · ' : '') + matches.length + ' / ' + records.length + ' 条'
    if (!featuresPage) {
      const id = nodeSelect.value || state.nodes[0]?.ID
      get('[data-open-graph]').href = id ? '/nodes/' + id + '/settings#l4' : '/nodes'
    }
    get('[data-empty]').hidden = matches.length !== 0
    get('[data-empty]').textContent = records.length ? '没有符合筛选条件的条目。' : '暂无配置。'
    if (!featuresPage) {
      const old = state.nodes.filter(n => !n.Policy.http && filtered('[data-node-select]', n.ID))
      const pending = get('[data-pending]')
      pending.replaceChildren()
      pending.hidden = !old.length
      for (const n of old) {
        const item = el('div', 'node-tools')
        item.append(link(n.Name, '/nodes/' + n.ID + '/settings#l4'), status(n))
        pending.append(item)
      }
    }
  }

  get('[data-refresh]').addEventListener('click', () => {
    if (!dirty || confirm('重新载入将放弃尚未保存的链路更改。继续吗？')) load()
  })

  if (!graph) {
    const filters = get('.filter-bar')
    filters.addEventListener('input', renderTable)
    get('[data-reset]').addEventListener('click', () => {
      for (const control of filters.querySelectorAll('select,input')) control.value = ''
      params.delete('cert_id')
      params.delete('node_id')
      history.replaceState(null, '', location.pathname)
      sortIndex = -1
      renderTable()
    })
    get('[data-add-feature]')?.addEventListener('click', () => editor.feature(null, 0))
    load()
    return
  }

  // Listener changes are a single, version-checked node update. A second
  // browser tab can never silently replace a newer revision on the server.
  get('[data-add-listener]').addEventListener('click', () => editor.listener())
  discardPaused.addEventListener('change', () => {
    setDirty(discardPaused.checked || JSON.stringify(state.node.Config) !== JSON.stringify(saved))
  })
  nodeSelect.addEventListener('change', () => {
    const id = nodeSelect.value
    nodeSelect.value = root.dataset.node
    if (id !== root.dataset.node) location.assign('/nodes/' + id + '/settings#l4')
  })
  listenerSelect.addEventListener('change', () => {
    state.address = listenerSelect.value
    draw()
    if (!dirty) history.replaceState(null, '', l4Model.url(state.node, state.address))
  })
  get('[data-discard]').addEventListener('click', () => {
    state.node.Config = structuredClone(saved)
    setDirty(false)
    announce('')
    draw()
  })
  saveForm.addEventListener('submit', async e => {
    e.preventDefault()
    if (!dirty || fetching || saveForm.inert) return
    saveForm.inert = true
    try {
      await post(state.node.Revision, state.node.Config)
      setDirty(false)
      history.replaceState(null, '', l4Model.url(state.node, state.address))
      await load('链路已保存。')
      message.scrollIntoView({block: 'nearest'})
      // The node reports applied/rejected asynchronously. Don't overwrite a
      // new draft, a pending dialog, or another administrator's edits.
      const expected = state.node.Revision
      for (const ms of [1000, 3500, 10000]) {
        setTimeout(async () => {
          if (dirty || fetching || !root.open || document.hidden || expected !== state.node.Revision || state.node.Applied === expected || state.node.Issue) return
          try {
            const data = await (await request('/l4/config')).json()
            const result = data.Nodes.find(n => n.ID === state.node.ID)
            if (dirty || fetching || result?.Revision !== expected || state.node.Revision !== expected) return
            Object.assign(state.node, {Applied: result.Applied, Issue: result.Issue, Online: result.Online})
            get('[data-state]').firstElementChild.replaceWith(status(state.node))
          } catch { /* Last confirmed status remains visible until a manual refresh. */ }
        }, ms)
      }
    } catch (err) {
      announce(err.message)
      message.scrollIntoView({block: 'center'})
    } finally {
      saveForm.inert = false
    }
  })
  function openGraph() {
    if (location.hash === '#l4' || (!location.hash && params.has('listen'))) root.open = true
    if (root.open && !loaded) load()
  }
  root.addEventListener('toggle', () => { if (root.open && !loaded) load() })
  document.querySelector('.settings-nav a[href="#l4"]')?.addEventListener('click', () => { root.open = true })
  addEventListener('hashchange', openGraph)
  openGraph()
})()

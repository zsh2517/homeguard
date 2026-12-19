(() => {
  const settings = document.querySelector('.node-settings')
  if (settings) {
    const links = [...settings.querySelectorAll('.settings-nav a')]
    const highlight = () => {
      const current = links.find(link => link.hash === location.hash) || links[0]
      for (const link of links) {
        if (link === current) link.setAttribute('aria-current', 'location')
        else link.removeAttribute('aria-current')
      }
    }
    highlight()
    addEventListener('hashchange', highlight)
    const fallback = document.getElementById('node-fallback')
    if (!fallback) return
    const { https_addr: address, proxy_protocol: protocol } = fallback.elements
    const sync = () => { protocol.disabled = !address.value.trim() }
    address.addEventListener('input', sync)
    addEventListener('pageshow', sync)
    sync()
    return
  }

  const rows = [...document.querySelectorAll('.node-list [data-id]')]
  const refresh = document.getElementById('refresh-nodes')
  const timestamp = document.getElementById('refresh-time')
  const feedback = document.getElementById('refresh-message')
  const reload = document.getElementById('nodes-reload')

  function updateSeen(element) {
    const epoch = Number(element.dataset.seen)
    if (!epoch) return
    const seconds = Math.max(0, Math.round(Date.now() / 1000 - epoch))
    if (seconds < 60) element.textContent = seconds + ' 秒前'
    else if (seconds < 3600) element.textContent = Math.floor(seconds / 60) + ' 分钟前'
    else if (seconds < 86400) element.textContent = Math.floor(seconds / 3600) + ' 小时前'
    else element.textContent = element.title.slice(0, 10)
  }

  function sync(rowsByID) {
    let changed = rows.length !== Object.keys(rowsByID).length
    let online = 0
    let updates = 0
    for (const row of rows) {
      const current = rowsByID[row.dataset.id]
      const status = row.querySelector('[data-status]')
      const seen = row.querySelector('[data-seen]')
      const version = row.querySelector('[data-version]')
      const maintenance = row.querySelector('[data-maintenance]')
      const target = maintenance.querySelector('[name="target_version"]')
      const hint = maintenance.querySelector('[data-upgrade-hint]')
      const upgrade = current?.Upgrade
      // Update live fields without replacing an open detail or confirmation.
      const stale = !current || current.Name !== row.querySelector('.node-name strong').textContent ||
        current.CanRestart !== !!maintenance.querySelector('form[action$="/restart"]') ||
        upgrade.ShowButton !== !!(target || hint) || upgrade.Available !== !!target ||
        (target && (target.value !== upgrade.TargetVersion || version.textContent !== upgrade.Version))
      if (stale) {
        changed = true
        row.querySelector('[data-stale]').hidden = false
        maintenance.hidden = true
      }
      status.textContent = current?.Status || '已移除'
      status.classList.toggle('badge-ok', current?.Status === '在线')
      status.classList.toggle('badge-warn', current?.Status === '重启中')
      status.classList.toggle('badge-danger', !current || current.Status === '离线')
      if (!current) continue
      if (current.Status === '在线') online++
      if (upgrade.Available) updates++
      seen.dataset.seen = current.SeenUnix
      seen.title = current.Seen
      row.querySelector('[data-last]').textContent = current.Seen
      version.textContent = upgrade.Version
      const summary = row.querySelector('[data-upgrade]')
      summary.textContent = upgrade.Status || (upgrade.Available ? '可更新至 ' + upgrade.TargetVersion : '')
      summary.title = upgrade.Hint
      for (const field of row.querySelectorAll('[data-setting]')) {
        field.textContent = current.Config[field.dataset.setting] || (field.dataset.setting === 'Note' ? '' : '—')
      }
      row.querySelector('[data-reason]').textContent = upgrade.ShowButton ? '' : upgrade.Hint
      if (hint) {
        hint.textContent = upgrade.Hint
        hint.previousElementSibling.title = upgrade.Hint
      }
      updateSeen(seen)
    }
    document.querySelector('[data-online]').textContent = online
    document.querySelector('[data-updates]').textContent = updates
    if (changed) reload.hidden = false
  }

  let busy = false
  let timer
  async function poll() {
    if (busy || document.hidden) return
    clearTimeout(timer)
    busy = true
    refresh.setAttribute('aria-busy', 'true')
    const request = new AbortController()
    const timeout = setTimeout(() => request.abort(), 10000)
    try {
      const response = await fetch('/nodes/status', {
        redirect: 'error', cache: 'no-store', signal: request.signal
      })
      if (!response.ok) throw new Error('status unavailable')
      sync(await response.json())
      timestamp.textContent = '已刷新 ' + new Date().toLocaleTimeString() + ' · 每 15 秒更新'
      feedback.textContent = ''
    } catch {
      feedback.textContent = '状态刷新失败，显示上次结果。'
      reload.hidden = false
    } finally {
      clearTimeout(timeout)
      refresh.removeAttribute('aria-busy')
      busy = false
      if (!document.hidden) timer = setTimeout(poll, 15000)
    }
  }
  for (const row of rows) updateSeen(row.querySelector('[data-seen]'))
  timestamp.textContent = '每 15 秒自动更新状态'
  timer = setTimeout(poll, 15000)
  refresh.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    poll()
  })
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearTimeout(timer)
    else poll()
  })
})()

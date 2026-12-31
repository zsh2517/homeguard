(() => {
  const nav = document.getElementById('main-nav')
  const menu = document.querySelector('.menu-toggle')
  const sidebar = document.querySelector('.sidebar-toggle')
  const backdrop = document.querySelector('.nav-backdrop')
  const desktop = matchMedia('(min-width: 1100px)')
  const main = document.getElementById('main')
  const account = document.querySelector('.account-bar')

  function setDrawer(open, focus = true) {
    nav.hidden = !desktop.matches && !open
    menu.setAttribute('aria-expanded', String(open))
    menu.setAttribute('aria-label', open ? '关闭导航' : '展开导航')
    backdrop.hidden = !open
    main.inert = account.inert = open
    document.body.classList.toggle('drawer-open', open)
    if (focus) {
      if (open) (nav.querySelector('[aria-current]') || nav.querySelector('a')).focus()
      else menu.focus()
    }
  }
  function setCompact(compact) {
    document.body.classList.toggle('compact', compact)
    sidebar.title = compact ? '展开导航' : '收起导航'
    sidebar.setAttribute('aria-label', sidebar.title)
    sidebar.setAttribute('aria-expanded', String(!compact))
  }
  function layout() {
    menu.hidden = desktop.matches
    sidebar.hidden = !desktop.matches
    setDrawer(false, false)
  }
  layout()
  desktop.addEventListener('change', layout)
  try { setCompact(localStorage.getItem('hg.compact') === '1') } catch {}
  sidebar.addEventListener('click', () => {
    const compact = !document.body.classList.contains('compact')
    setCompact(compact)
    try { localStorage.setItem('hg.compact', compact ? '1' : '0') } catch {}
  })
  menu.addEventListener('click', () => setDrawer(nav.hidden))
  backdrop.addEventListener('click', () => setDrawer(false))
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (!backdrop.hidden) setDrawer(false)
      const details = e.target.closest('details[open]')
      if (details) {
        details.open = false
        details.querySelector('summary')?.focus()
      }
    }
  })

  // Keep secondary actions out of the table layout, including in scrollable lists.
  for (const button of document.querySelectorAll('[data-dialog]')) {
    const dialog = document.getElementById(button.dataset.dialog)
    if (!dialog || !dialog.showModal) continue
    button.hidden = false
    button.addEventListener('click', () => dialog.showModal())
    dialog.querySelector('[data-close]')?.addEventListener('click', () => dialog.close())
  }

  for (const button of document.querySelectorAll('[data-copy-target]')) {
    const source = document.getElementById(button.dataset.copyTarget)
    if (!source) continue
    button.hidden = false
    const original = button.textContent
    let timer
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(source.value ?? source.textContent)
        button.textContent = '已复制'
      } catch {
        if (source.select) { source.focus(); source.select() }
        else getSelection()?.selectAllChildren(source)
        button.textContent = '请手动复制'
      }
      clearTimeout(timer)
      timer = setTimeout(() => { button.textContent = original }, 2000)
    })
  }

  for (const bar of document.querySelectorAll('[data-filter-bar]')) {
    const list = document.getElementById(bar.dataset.filterBar)
    const rows = Array.from(list.querySelectorAll('[data-record]'))
    const inputs = Array.from(bar.querySelectorAll('[data-filter]'))
    const count = bar.querySelector('output')
    const empty = document.querySelector('[data-no-results]')
    const update = () => {
      let visible = 0
      for (const row of rows) {
        row.hidden = !inputs.every(input => {
          const key = input.dataset.filter
          if (!input.value) return true
          if (key === 'search') return row.dataset.search.toLowerCase().includes(input.value.trim().toLowerCase())
          const choices = (row.dataset[key] || '').split(' ')
          return choices.includes(input.value) || choices.includes('*')
        })
        if (!row.hidden) visible++
      }
      count.textContent = visible === rows.length ? '共 ' + visible + ' 条' : visible + ' / ' + rows.length + ' 条'
      if (empty) empty.hidden = visible !== 0 || !rows.length
      list.hidden = visible === 0 && rows.length > 0
    }
    bar.hidden = false
    bar.addEventListener('input', update)
    bar.querySelector('[data-reset]').addEventListener('click', () => {
      for (const input of inputs) input.value = ''
      update()
    })
    update()
  }

  for (const input of document.querySelectorAll('[data-member-filter]')) {
    const list = document.getElementById(input.dataset.memberFilter)
    input.hidden = false
    input.addEventListener('input', () => {
      for (const label of list.querySelectorAll('label.toggle')) {
        label.hidden = !label.textContent.toLowerCase().includes(input.value.trim().toLowerCase())
      }
    })
  }

  // Include controls bound via form= as well as the form's descendants.
  // Read defaults from the DOM, never cache draft credentials in browser storage.
  const forms = Array.from(document.querySelectorAll('form[data-dirty-guard]'))
  const dateTime = document.createElement('input')
  dateTime.type = 'datetime-local'
  const dirty = form => form.hasAttribute('data-unsaved') || form.hasAttribute('data-list-changed') || Array.from(form.elements).some(el => {
    if (!el.name || el.readOnly || el.type === 'submit') return false
    if (el.type === 'checkbox' || el.type === 'radio') return el.checked !== el.defaultChecked
    if (el.tagName === 'SELECT') return el.selectedIndex !== Math.max(0, Array.from(el.options).findIndex(o => o.defaultSelected))
    if (el.type === 'datetime-local') {
      // Browsers omit zero seconds in .value but may keep them in .defaultValue.
      dateTime.value = el.defaultValue
      return el.value !== dateTime.value
    }
    return 'defaultValue' in el && el.value !== el.defaultValue
  })
  function refresh() {
    for (const form of forms) form.toggleAttribute('data-dirty', dirty(form))
  }
  let leaving = false
  addEventListener('input', refresh)
  addEventListener('change', refresh)
  addEventListener('pageshow', () => {
    leaving = false
    for (const form of document.forms) form.removeAttribute('data-submitting')
    refresh()
  })
  addEventListener('beforeunload', e => {
    if (!leaving && forms.some(dirty)) { e.preventDefault(); e.returnValue = true }
  })
  addEventListener('submit', e => {
    const form = e.target
    if (e.defaultPrevented || form.method !== 'post') return
    if (form.hasAttribute('data-submitting')) { e.preventDefault(); return }
    const warnings = []
    const members = form.querySelector('.app-members')
    if (members?.querySelector('[value="all"]:checked')) {
      if (!members.querySelector('[value="all"]').defaultChecked) warnings.push('所有用户都将可以登录该应用。')
      if (members.querySelector('.member-grid input:checked:not([checked]), .member-grid input[checked]:not(:checked)')) {
        warnings.push('本次对隐藏名单的修改不会保存，将保留上次保存的指定名单。')
      }
    }
    if (forms.some(other => other !== form && dirty(other))) warnings.push('其他区域有未保存的更改。继续会放弃这些更改。')
    if (form.dataset.permissionConfirm) warnings.push(form.dataset.permissionConfirm)
    if (form.dataset.confirm) warnings.push(form.dataset.confirm)
    if (warnings.length && !confirm(warnings.join('\n') + '\n确定继续吗？')) { e.preventDefault(); return }
    if (e.submitter?.value === 'download' || form.target === '_blank') return
    form.setAttribute('data-submitting', '')
    leaving = true
    setTimeout(() => { form.removeAttribute('data-submitting'); leaving = false }, 8000)
  })
})()

(() => {
  const form = document.getElementById('audit-filters')
  const pickers = Array.from(form.querySelectorAll('.log-picker'))
  function closeOthers(target) {
    for (const picker of pickers) {
      if (picker.open && !picker.contains(target)) picker.open = false
    }
  }
  document.addEventListener('click', event => closeOthers(event.target))
  document.addEventListener('focusin', event => closeOthers(event.target))

  for (const picker of pickers) {
    const field = picker.dataset.field
    const summary = picker.querySelector('summary span')
    const search = picker.querySelector('input[type=search]')
    const clear = picker.querySelector('[data-clear]')
    const add = picker.querySelector('[data-add]')
    const list = picker.querySelector('.log-options')
    const empty = picker.querySelector('p')
    const byID = field.endsWith('_id')
    const options = Array.from(list.children)
    const value = () => field === 'site' ? search.value.trim().toLowerCase() : search.value.trim()
    const checkbox = label => label.querySelector('input')
    const title = label => label.querySelector('span').textContent
    search.parentElement.hidden = false

    function refresh() {
      const selected = options.filter(label => checkbox(label).checked).map(title)
      summary.title = selected.join('、')
      summary.textContent = selected[0] || '全部'
      const extra = selected.length - 1
      const badge = picker.querySelector('summary b')
      badge.hidden = extra < 1
      badge.textContent = extra > 0 ? '+' + extra : ''
      clear.disabled = !selected.length
    }
    function filter() {
      const raw = value()
      const term = raw.toLowerCase()
      let matches = 0
      for (const label of options) {
        label.hidden = !label.textContent.toLowerCase().includes(term) && !(byID && checkbox(label).value === term)
        if (!label.hidden) matches++
      }
      add.hidden = !raw || (byID && !/^[1-9][0-9]*$/.test(raw)) || options.some(o => checkbox(o).value === raw)
      add.textContent = add.hidden ? '' : '使用' + (byID ? ' ID ' : ' ') + raw
      empty.hidden = matches > 0 || !add.hidden
      list.scrollTop = 0
    }
    function resetSearch() {
      search.value = ''
      filter()
      refresh()
      search.focus()
    }
    add.addEventListener('click', () => {
      if (add.hidden) return
      const label = document.createElement('label')
      const box = document.createElement('input')
      box.type = 'checkbox'
      box.name = field
      box.value = value()
      box.checked = true
      const span = document.createElement('span')
      span.textContent = box.value
      label.append(box, span)
      options.unshift(label)
      list.prepend(label)
      resetSearch()
    })
    clear.addEventListener('click', () => {
      for (const label of options) checkbox(label).checked = false
      resetSearch()
    })
    search.addEventListener('input', filter)
    search.addEventListener('keydown', event => {
      if (event.isComposing || !['Enter', 'ArrowDown'].includes(event.key)) return
      event.preventDefault()
      const first = options.find(label => !label.hidden)
      if (event.key === 'ArrowDown') {
        if (first) checkbox(first).focus()
        return
      }
      if (!value()) return
      const match = options.find(o => checkbox(o).value === value()) || first
      if (match) {
        checkbox(match).checked = true
        resetSearch()
      } else add.click()
    })
    list.addEventListener('change', refresh)
    picker.addEventListener('toggle', () => {
      if (picker.open) {
        closeOthers(picker)
        resetSearch()
      }
    })
    refresh()
    window.addEventListener('pageshow', refresh)
  }

  // Pagination is based on the last submitted filters. Changing the size
  // submits the current fields without carrying over an old row boundary.
  document.querySelector('.log-pages select')?.addEventListener('change', () => {
    form.action = location.pathname + '#records'
    form.requestSubmit()
  })
  form.addEventListener('formdata', ({ formData }) => {
    for (const [key, value] of Array.from(formData)) {
      if (!value) formData.delete(key)
    }
  })
  // Reuse only the last count in this tab while paging through a fixed
  // window. A fresh search always recounts, including after membership edits.
  async function showTotal(count) {
    const { countUrl, countKey } = count.dataset
    const key = 'hg.log-count'
    const show = total => {
      if (/^\d+$/.test(total)) count.textContent = '共 ' + Number(total).toLocaleString('zh-CN') + ' 条'
    }
    if (count.hasAttribute('data-paged')) {
      try {
        const cached = JSON.parse(sessionStorage.getItem(key))
        if (cached?.id === countKey && cached.until > Date.now()) return show(cached.total)
      } catch {}
    }
    // On timeout leave the page length visible and avoid retrying on every click.
    let total = ''
    try {
      const response = await fetch(countUrl, { redirect: 'error' })
      if (response.ok) total = await response.text()
    } catch {}
    show(total)
    try {
      sessionStorage.setItem(key, JSON.stringify({ id: countKey, total, until: Date.now() + 30000 }))
    } catch {}
  }
  const count = document.querySelector('[data-count-url]')
  if (count) showTotal(count)

  const presets = document.getElementById('quick-range')
  const select = presets.querySelector('select')
  const start = form.elements.from
  const end = form.elements.until
  presets.hidden = false
  function showCustomRange() {
    select.value = start.value || end.value ? 'custom' : 'all'
    presets.parentElement.toggleAttribute('data-compact', select.value !== 'custom')
  }
  showCustomRange()
  window.addEventListener('pageshow', showCustomRange)

  // Store exact UTC+8 minutes in the existing URL fields so pagination and
  // credential requests stay on the same window, even in another time zone.
  const minute = date => date.toISOString().slice(0, 16)
  select.addEventListener('change', () => {
    presets.parentElement.toggleAttribute('data-compact', select.value !== 'custom')
    if (select.value === 'custom') return
    if (select.value === 'all') {
      start.value = ''
      end.value = ''
      return
    }
    const now = new Date(Date.now() + 8 * 3600000)
    end.value = minute(now)
    if (select.value === 'today') now.setUTCHours(0, 0)
    else now.setUTCMinutes(now.getUTCMinutes() - Number(select.value) + 1)
    start.value = minute(now)
  })
  for (const field of [start, end]) {
    field.addEventListener('input', () => { select.value = 'custom' })
  }
})()

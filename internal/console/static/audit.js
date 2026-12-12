(() => {
  const form = document.getElementById('audit-filters')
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

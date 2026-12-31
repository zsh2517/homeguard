// Preserve the clicked target even when a short final section cannot reach the top.
const links = Array.from(document.querySelectorAll('.site-aside a[href^="#"]'))
const sections = links.map(link => document.getElementById(link.hash.slice(1)))
const rail = document.querySelector('.site-aside nav')
const picker = document.createElement('select')
picker.setAttribute('aria-label', '跳转到站点设置分区')
for (const link of links) picker.add(new Option(link.textContent.trim(), link.hash))
picker.addEventListener('change', () => links[picker.selectedIndex].click())
rail.prepend(picker)
let pending = false
function syncSection() {
  const requested = links.findIndex(link => link.hash === location.hash)
  const offset = parseFloat(getComputedStyle(sections[0]).scrollMarginTop) || 0
  let active = 0
  for (let i = 0; i < sections.length; i++) {
    if (sections[i].getBoundingClientRect().top <= offset + 30) active = i
  }
  if (scrollY > 0 && Math.ceil(innerHeight + scrollY) >= document.documentElement.scrollHeight) {
    active = requested >= 0 && sections[requested].getBoundingClientRect().top >= offset - 2 ? requested : links.length - 1
  }
  picker.selectedIndex = active
  links.forEach((link, i) => {
    if (i !== active) link.removeAttribute('aria-current')
    else link.setAttribute('aria-current', 'location')
  })
  pending = false
}
function onScroll() {
  if (!pending) { pending = true; requestAnimationFrame(syncSection) }
}
addEventListener('scroll', onScroll, { passive: true })
addEventListener('resize', onScroll)
addEventListener('hashchange', onScroll)

const settings = document.getElementById('site-settings')
const fields = settings.elements
const mapping = document.querySelector('.identity-fields')
const message = document.querySelector('[data-error-field]')
const cacheRules = document.getElementById('cache-rules')
const originalRules = Array.from(cacheRules.children)
const addRule = document.getElementById('add-cache-rule')
const cacheNotice = document.getElementById('cache-notice')
function refreshCacheRules() {
  const rows = Array.from(cacheRules.children)
  settings.toggleAttribute('data-list-changed', rows.length !== originalRules.length || rows.some((row, i) => row !== originalRules[i]))
  addRule.disabled = rows.length >= 64
  addRule.hidden = false
  let cached = fields.cache_mode.value !== 'no_store'
  rows.forEach((row, i) => {
    const n = i + 1
    row.querySelector('legend span').textContent = n
    row.querySelector('[name=cache_rule_pattern]').id = 'cache-rule-' + n
    row.querySelector('[name=cache_rule_must_revalidate]').value = n
    row.querySelector('.row-actions').hidden = false
    row.querySelector('[data-move=up]').disabled = i === 0
    row.querySelector('[data-move=down]').disabled = n === rows.length
    const mode = row.querySelector('select').value
    const age = row.querySelector('[name=cache_rule_max_age]')
    age.id = 'cache-age-' + n
    age.required = mode === 'custom'
    if (!age.required && !age.validity.valid) age.value = ''
    if (mode !== 'no_store') cached = true
  })
  cacheNotice.hidden = !cached
}
function changeCacheRules() {
  refreshCacheRules()
  settings.dispatchEvent(new Event('input', {bubbles:true}))
}
addRule.addEventListener('click', () => {
  const template = document.getElementById('new-cache-rule')
  cacheRules.append(template.content.cloneNode(true))
  changeCacheRules()
  cacheRules.lastElementChild.querySelector('input').focus()
})
cacheRules.addEventListener('click', e => {
  const button = e.target.closest('button')
  if (!button) return
  const row = button.closest('.cache-rule')
  if (button.hasAttribute('data-remove')) {
    const adjacent = row.nextElementSibling || row.previousElementSibling
    row.remove()
    changeCacheRules()
    const next = adjacent?.querySelector('input') || addRule
    next.focus()
    return
  }
  if (button.dataset.move === 'up') row.previousElementSibling.before(row)
  else row.nextElementSibling.after(row)
  changeCacheRules()
  if (button.disabled) row.querySelector('input').focus()
  else button.focus()
})
cacheRules.addEventListener('change', refreshCacheRules)
fields.cache_mode.addEventListener('change', refreshCacheRules)
addEventListener('pageshow', refreshCacheRules)
refreshCacheRules()

const sync = () => {
  const check = fields.insecure_skip_verify
  if (!/^https:\/\//i.test(fields.upstream_url.value.trim()) && !check.checked) check.disabled = true
  else check.disabled = false
  fields.upstream_host.required = fields.upstream_host_mode.value === 'custom'
  onScroll()
}
new MutationObserver(sync).observe(settings, {attributes: true, attributeFilter: ['data-dirty']})
addEventListener('input', sync)
addEventListener('pageshow', sync)
fields.identity_headers_enabled.addEventListener('change', () => { mapping.open = fields.identity_headers_enabled.checked })
settings.addEventListener('submit', () => {
  const changes = []
  const retry = settings.hasAttribute('data-unsaved') || !!fields.copy_source_id
  const nodes = Array.from(document.querySelectorAll('[name="node_ids"]'))
  if ((retry || nodes.some(n => n.defaultChecked)) && !nodes.some(n => n.checked)) changes.push('未分配节点，站点将暂停访问。')
  if (fields.clear_identity_header_key?.checked) changes.push('将清除加密密钥，身份信息将改为明文传递。')
  const password = fields.identity_password_enabled
  if (fields.identity_headers_enabled.checked && password?.checked &&
      (retry || !password.defaultChecked || !fields.identity_headers_enabled.defaultChecked || !fields.site_group_id.selectedOptions[0].defaultSelected)) changes.push('上游将能读取访客独立密码原文，包括用于验证的网站组共享密码。')
  if (fields.access_log_mode.value === 'detailed' && (retry || !fields.access_log_mode.selectedOptions[0].defaultSelected)) changes.push('详细记录将包含请求路径和查询参数。')
  if (fields.request_log_mode.value === 'detailed' && (retry || !fields.request_log_mode.selectedOptions[0].defaultSelected)) changes.push('访问日志将记录详细请求信息，请确认记录范围。')
  settings.dataset.confirm = changes.join('\n')
})
if (message) {
  const target = fields.namedItem(message.dataset.errorField)
  if (target?.focus) {
    target.setAttribute('aria-invalid', 'true')
    message.id = 'field-error'
    target.setAttribute('aria-errormessage', message.id)
    target.closest('label').after(message)
    target.focus({preventScroll:true})
    target.scrollIntoView({block:'center'})
  }
}
sync()

const generateKey = document.getElementById('generate-identity-key')
if (generateKey && window.crypto?.getRandomValues) {
  generateKey.hidden = false
  generateKey.addEventListener('click', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32))
    const encoded = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
    document.getElementById('identity-header-key').value = encoded
    settings.dispatchEvent(new Event('input', {bubbles:true}))
    const clear = document.querySelector('input[name="clear_identity_header_key"]')
    if (clear) clear.checked = false
    document.getElementById('identity-key-status').textContent = '已生成新密钥，保存站点后可查看和复制。'
  })
}

const copyDialog = document.getElementById('copy-options')
if (copyDialog) {
  const options = Array.from(copyDialog.querySelectorAll('input[type=checkbox]'))
  const passwords = options.filter(o => o.name === 'copy_password_ids')
  const all = document.getElementById('copy-all')
  const choices = new Map()
  const allowlist = options.find(opt => opt.dataset.fields === 'path_allowlist')
  if (allowlist) choices.set(allowlist, [[fields.path_allowlist, 'value', allowlist.dataset.rules]])
  const cacheOption = options.find(opt => opt.dataset.fields === 'cache_policy')
  const copiedRules = document.getElementById('copy-cache-rules')?.content
  const defaults = {visibility:'private', user_auth:true, enabled:true, upstream_host_mode:'upstream',
    policy:'allowlist', site_group_id:'0', node_ids:'1', request_log_mode:'basic', access_log_mode:'off'}
  function toggle(part) {
    if (part === cacheOption) {
      if (part.checked) {
        fields.cache_mode.value = part.dataset.mode
        cacheRules.replaceChildren(copiedRules)
      } else {
        part.dataset.mode = fields.cache_mode.value
        fields.cache_mode.value = 'no_store'
        copiedRules.append(...cacheRules.children)
      }
      refreshCacheRules()
      return
    }
    const names = part.dataset.fields.split(' ')
    if (!part.checked) {
      // Save the edited values so re-selecting a category restores the draft.
      const snapshot = []
      for (const field of fields) {
        const identity = /^identity_.*_(enabled|name)$/.test(field.name) || field.name === 'identity_headers_enabled'
        if (!names.includes(field.name) && !(identity && names.includes('identity'))) continue
        const property = ['checkbox','radio'].includes(field.type) ? 'checked' : 'value'
        snapshot.push([field, property, field[property]])
        const value = defaults[field.name]
        if (property === 'checked') field.checked = value === true || value === field.value
        else field.value = value || (identity ? 'X-HOMEGUARD-' + field.name.slice(9,-5).replaceAll('_','-').toUpperCase() : '')
      }
      choices.set(part, snapshot)
    } else {
      for (const [field, property, value] of choices.get(part) || []) field[property] = value
    }
  }
  function updateSummary() {
    const selected = passwords.filter(p => p.checked)
    document.getElementById('permission-preview').dataset.passwordCount = selected.filter(p => p.hasAttribute('data-active')).length
    const key = fields.copy_key
    let summary = '复制 ' + selected.length + ' 条独立密码'
    if (key) {
      summary += key.checked ? '，沿用原加密密钥（可替换）' : '，不复制原加密密钥'
      document.getElementById('copy-key-hint').textContent = key.checked ? '留空沿用原密钥，填写新密钥会覆盖该选择。' : '未选择复制密钥，留空时使用明文传递。'
    }
    document.getElementById('copy-summary').textContent = summary
  }
  const previous = new Map(options.map(opt => [opt, opt.checked]))
  const syncAll = () => { all.textContent = options.every(o => o.checked) ? '取消全选' : '全选' }
  all.addEventListener('click', () => {
    const select = !options.every(o => o.checked)
    for (const opt of options) opt.checked = select
    syncAll()
  })
  copyDialog.addEventListener('change', syncAll)
  copyDialog.addEventListener('cancel', () => {
    for (const opt of options) opt.checked = previous.get(opt)
    syncAll()
  })
  document.getElementById('apply-copy').addEventListener('click', () => {
    for (const opt of options) {
      if (opt.dataset.fields && previous.get(opt) !== opt.checked) toggle(opt)
      previous.set(opt, opt.checked)
    }
    if (fields.copy_key && !fields.copy_key.checked && !fields.identity_header_key.value) fields.identity_headers_enabled.checked = false
    updateSummary()
    fields.identity_headers_enabled.dispatchEvent(new Event('change', {bubbles:true}))
    settings.dispatchEvent(new Event('input', {bubbles:true}))
    copyDialog.close()
  })
  syncAll()
  updateSummary()
  if (copyDialog.hasAttribute('data-auto-open')) copyDialog.showModal()
}

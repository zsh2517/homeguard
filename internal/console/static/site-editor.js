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
const prereq = document.querySelector('.password-prereq')
const editor = document.querySelector('.password-editor')
const message = document.querySelector('[data-error-field]')
const draft = document.getElementById('site-draft')
const sync = () => {
  const dirty = settings.hasAttribute('data-dirty')
  draft.hidden = !dirty
  prereq.hidden = !dirty
  editor.hidden = dirty
  const check = fields.insecure_skip_verify
  if (!/^https:\/\//i.test(fields.upstream_url.value.trim()) && !check.checked) check.disabled = true
  else check.disabled = false
  const missing = fields.visibility.value === 'private' && !fields.user_auth.checked && !fields.password_auth.checked
  fields.user_auth.setCustomValidity(missing ? '请选择至少一种访问方式。' : '')
  fields.upstream_host.required = fields.upstream_host_mode.value === 'custom'
  onScroll()
}
new MutationObserver(sync).observe(settings, {attributes: true, attributeFilter: ['data-dirty']})
addEventListener('input', sync)
addEventListener('pageshow', sync)
fields.identity_headers_enabled.addEventListener('change', () => { mapping.open = fields.identity_headers_enabled.checked })
settings.addEventListener('submit', () => {
  const changes = []
  const isNew = settings.getAttribute('action') === '/sites'
  const retry = settings.hasAttribute('data-unsaved')
  const startedPublic = fields.visibility[0].defaultChecked
  const isPublic = fields.visibility.value === 'public'
  const inactiveAccount = isPublic || !fields.user_auth.checked
  const loginChanged = [fields.user_auth, fields.password_auth].some(el => el.checked !== el.defaultChecked)
  const scopeChanged = !fields.policy.selectedOptions[0].defaultSelected
  const membersChanged = document.querySelector('#members input:checked:not([checked]), #members input[checked]:not(:checked)')
  if ((isPublic && loginChanged) || (inactiveAccount && scopeChanged) ||
      ((inactiveAccount || fields.policy.value !== 'allowlist') && membersChanged)) {
    changes.push('本次对已隐藏选项的修改不会保存。登录方式、用户范围或指定名单将沿用上次保存的设置。')
  }
  if (fields.visibility.value === 'public' && (!startedPublic || isNew || retry)) changes.push('公开后，访客无需登录即可访问站点。')
  if (fields.visibility.value === 'private' && fields.user_auth.checked && fields.policy.value === 'authenticated' &&
      (retry || !fields.user_auth.defaultChecked || !fields.policy.selectedOptions[0].defaultSelected)) changes.push('所有已登录用户均可访问。原指定名单继续保留。')
  const nodes = Array.from(document.querySelectorAll('[name="node_ids"]'))
  if ((retry || nodes.some(n => n.defaultChecked)) && !nodes.some(n => n.checked)) changes.push('未分配节点，站点将暂停访问。')
  if (fields.clear_identity_header_key?.checked) changes.push('将清除加密密钥，身份信息将改为明文传递。')
  const password = fields.identity_password_enabled
  if (fields.identity_headers_enabled.checked && password?.checked &&
      (retry || !password.defaultChecked || !fields.identity_headers_enabled.defaultChecked)) changes.push('上游将能读取访客独立密码原文。')
  if (fields.access_log_mode.value === 'detailed' && (retry || !fields.access_log_mode.selectedOptions[0].defaultSelected)) changes.push('详细记录将包含请求路径和查询参数。')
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

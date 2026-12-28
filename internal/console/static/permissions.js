(() => {
  const settings = document.getElementById('site-settings')
  const fields = settings.elements
  const groupEditor = settings.hasAttribute('data-group-editor')
  const preview = document.getElementById('permission-preview')
  const count = document.getElementById('grant-count')
  const caution = document.getElementById('grant-caution')
  const groupPicker = fields.site_group_id
  const paths = fields.path_allowlist
  let hasPathRules = false
  const split = values => values?.split(' ').filter(Boolean) || []
  const userChoices = new Map()
  const groupChoices = new Map()
  for (const input of document.querySelectorAll('#members input')) {
    const label = input.closest('label')
    const choice = { input, name: label.dataset.name, disabled: label.hasAttribute('data-disabled'), members: split(label.dataset.users) }
    if (input.name === 'allowed_user_group_ids') groupChoices.set(input.value, choice)
    else userChoices.set(input.value, choice)
  }
  const sites = Array.from(document.querySelectorAll('#site-members input'))
  const chosen = (choices, initial) => [...choices].filter(([, v]) => initial ? v.input.defaultChecked : v.input.checked).map(([id]) => id)
  function own(initial) {
    const checked = input => initial ? input.defaultChecked : input.checked
    const mode = checked(fields.visibility[0]) ? 'public' : !checked(fields.user_auth) ? 'off' :
      initial ? Array.from(fields.policy.options).find(o => o.defaultSelected)?.value || 'allowlist' : fields.policy.value
    return {
      name: groupEditor ? '网站组' : '本站', mode,
      direct: mode === 'allowlist' ? chosen(userChoices, initial) : [],
      groups: mode === 'allowlist' ? chosen(groupChoices, initial) : [],
      password: mode !== 'public' && checked(fields.password_auth), count: preview.dataset.passwordCount
    }
  }
  function saved(element, prefix) {
    const data = element?.dataset
    if (!data?.mode) return null
    return { name: prefix + '「' + data.name + '」', mode: data.mode,
      direct: split(data.direct), groups: data.mode === 'allowlist' ? split(data.groups) : [],
      password: element.hasAttribute('data-password-enabled'), count: data.password }
  }
  const initial = own(true)
  const initialGroup = saved(groupPicker && Array.from(groupPicker.options).find(o => o.defaultSelected), '网站组')
  const userName = id => (userChoices.get(id)?.name || '#' + id) + (userChoices.get(id)?.disabled ? '（已停用）' : '')
  const everyone = rule => rule?.mode === 'public' || rule?.mode === 'authenticated'
  function grants(rules) {
    const map = new Map()
    function add(id, cause) {
      if (!map.has(id)) map.set(id, [])
      map.get(id).push(cause)
    }
    for (const rule of rules) {
      if (rule.mode !== 'allowlist') continue
      for (const id of rule.direct) add(id, rule.name + '直接授权')
      for (const gid of rule.groups) {
        const group = groupChoices.get(gid)
        if (group) for (const id of group.members) add(id, rule.name + '的用户组「' + group.name + '」')
      }
    }
    return map
  }
  const before = grants([initial, initialGroup].filter(Boolean))
  function describe(rule) {
    const parts = []
    if (rule.mode === 'public') return '公开，任何人无需登录即可访问'
    if (rule.mode === 'authenticated') parts.push('所有已登录用户')
    if (rule.direct.length) parts.push('直接授权给 ' + rule.direct.map(userName).join('、'))
    for (const id of rule.groups) {
      const group = groupChoices.get(id)
      if (group) parts.push('用户组「' + group.name + '」：' + (group.members.map(userName).join('、') || '暂无成员'))
    }
    if (rule.password) parts.push((rule.name === '本站' ? '本站' : '共享') + '独立密码（有效 ' + rule.count + ' 条）')
    return parts.join(' · ') || '未授予访问权限'
  }
  function line(label, text, result = false) {
    const row = document.createElement('div')
    const dt = document.createElement('dt')
    const dd = document.createElement('dd')
    if (result) row.className = 'grant-result'
    dt.textContent = label
    dd.textContent = text
    row.append(dt, dd)
    preview.append(row)
  }
  function warnings() {
    const local = own(false)
    const inherited = saved(groupPicker?.selectedOptions[0], '网站组')
    const rules = [local, inherited].filter(Boolean)
    const current = grants(rules)
    const publicAccess = rules.some(rule => rule.mode === 'public')
    const all = rules.find(everyone)
    const effective = [...current.keys()].filter(id => userChoices.has(id) && !userChoices.get(id).disabled)
    const methods = []
    if (publicAccess) methods.push('所有访客无需登录即可访问')
    else {
      if (all) methods.push('所有已登录用户')
      else if (effective.length) methods.push(effective.map(userName).join('、'))
      for (const rule of rules) if (rule.password && Number(rule.count)) methods.push(rule.name + '的有效独立密码')
    }
    count.textContent = '已选 ' + (groupChoices.size ? local.groups.length + ' 个用户组、' : '') + local.direct.length + ' 名用户'
    preview.replaceChildren()
    line(groupEditor ? '组内授权' : '本站授权', describe(local))
    if (inherited) line('继承授权', inherited.name + ' · ' + describe(inherited))
    hasPathRules = !!paths?.value.trim()
    const hasExceptions = !publicAccess && hasPathRules
    if (hasExceptions) line('白名单路径', '所有访客无需登录即可访问')
    line(groupEditor ? '组授予的范围' : hasExceptions ? '其他路径' : '最终范围', methods.join(' 或 ') || '暂无可用的访问方式', true)
    preview.hidden = false
    document.querySelector('.grant-fallback')?.setAttribute('hidden', '')
    const messages = []
    const kept = []
    const repeated = []
    const affectedSites = groupEditor ? sites.filter(s => s.checked).map(s => saved(s, '站点')) : []
    const localGrants = grants(affectedSites)
    for (const [id, sources] of current) {
      const reasons = sources.concat(localGrants.get(id) || [])
      if (reasons.length > 1 && !userChoices.get(id)?.disabled) repeated.push(userName(id) + '（' + reasons.join('、') + '）')
    }
    for (const [id, prior] of before) {
      if (userChoices.get(id)?.disabled) continue
      const reasons = [...(current.get(id) || [])]
      if (!prior.some(reason => !reasons.includes(reason))) continue
      if (all) reasons.push(all.name + (all.mode === 'public' ? '公开' : '允许所有已登录用户'))
      reasons.push(...(localGrants.get(id) || []))
      for (const rule of affectedSites) if (everyone(rule)) reasons.push(rule.name + '允许所有用户')
      if (reasons.length) kept.push(userName(id) + '（' + reasons.join('、') + '）')
    }
    if (repeated.length) messages.push('存在重复授权：' + repeated.join('；') + '。')
    if (kept.length) messages.push('取消后仍可访问：' + kept.join('；') + '。')
    if (inherited?.mode === 'public' && local.mode !== 'public') messages.push('网站组已公开，本地限制不会阻止匿名访问。')
    if (inherited && !groupPicker.selectedOptions[0].defaultSelected && inherited.mode !== 'public') messages.push('将额外继承' + inherited.name + '的授权：' + describe(inherited) + '。')
    if (groupEditor && sites.some(s => s.checked && !s.defaultChecked)) messages.push('新增成员站点将同时接受网站组授权：' + describe(local) + '。')
    const forwards = sites.filter(s => s.checked && s.hasAttribute('data-forwards-password')).map(s => s.dataset.name)
    if (local.password && forwards.length) messages.push('使用共享密码登录以下站点时，上游将收到该密码原文：' + forwards.join('、') + '。')
    caution.textContent = messages.join('\n')
    caution.hidden = !messages.length
    return messages
  }
  const prereq = document.querySelector('.password-prereq')
  const editor = document.querySelector('.password-editor')
  const draft = document.getElementById('site-draft')
  const sync = () => {
    const dirty = settings.hasAttribute('data-dirty')
    draft.hidden = !dirty
    prereq.hidden = !dirty
    editor.hidden = dirty
    const missing = fields.visibility.value === 'private' && !fields.user_auth.checked && !fields.password_auth.checked
    fields.user_auth.setCustomValidity(missing ? '请选择至少一种访问方式。' : '')
  }
  new MutationObserver(sync).observe(settings, {attributes: true, attributeFilter: ['data-dirty']})
  settings.addEventListener('submit', () => {
    const changes = []
    const isNew = settings.getAttribute('action').match(/^\/(sites|site-groups)$/)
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
    if (!isPublic && paths?.value.trim() && (retry || startedPublic || paths.value !== paths.defaultValue)) {
      changes.push('匹配白名单的路径将免网关登录，包括 POST、DELETE 等请求。')
    }
    if (fields.visibility.value === 'private' && fields.user_auth.checked && fields.policy.value === 'authenticated' &&
        (retry || !fields.user_auth.defaultChecked || !fields.policy.selectedOptions[0].defaultSelected)) changes.push('所有已登录用户均可访问。原指定名单继续保留。')
    settings.dataset.permissionConfirm = changes.concat(warnings()).join('\n')
  })
  function refresh() { sync(); warnings() }
  paths?.addEventListener('input', () => {
    if (!!paths.value.trim() !== hasPathRules) warnings()
  })
  addEventListener('change', e => {
    if (e.target.form === settings && e.target.matches('select,[type=checkbox],[type=radio]')) refresh()
  })
  addEventListener('pageshow', refresh)
  refresh()
})()

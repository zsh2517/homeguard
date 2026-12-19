(() => {
  const kind = document.querySelector('[data-provider-kind]')
  if (kind) {
    const form = kind.form
    const ak = form.elements.access_key
    const sk = form.elements.secret
    const requirements = () => {
      const paired = kind.value === 'dynadot'
      ak.required = !ak.disabled && (!paired || !kind.disabled || !!sk.value.trim())
      sk.required = !kind.disabled || (paired && !!ak.value.trim())
    }
    const configure = () => {
      const {access, secret} = kind.selectedOptions[0].dataset
      const label = form.querySelector('[data-ak-label]')
      const paired = kind.value === 'dynadot'
      label.hidden = ak.disabled = !access
      label.querySelector('span').textContent = access
      ak.type = paired ? 'password' : 'text'
      ak.autocomplete = paired ? 'new-password' : 'off'
      form.querySelector('[data-ak-help]').textContent = paired ?
        'API Key 和 API Secret 均加密保存，必须同时填写。' + (kind.disabled ? '两项均留空可保留原凭据。' : '') :
        '此标识会以明文保存。'
      form.querySelector('[data-secret-label]').textContent = secret
      requirements()
    }
    ak.addEventListener('input', requirements)
    sk.addEventListener('input', requirements)
    kind.addEventListener('change', () => {
      ak.value = sk.value = ''
      ak.defaultValue = ''
      configure()
    })
    configure()
  }

  const request = document.querySelector('[data-cert-request]')
  if (!request) return
  const form = request.closest('form')
  const picker = form.querySelector('[data-cert-select]')
  const fields = form.elements
  const domainList = request.querySelector('[data-domain-list]')
  const restricted = request.querySelector('[data-restrict]')
  const http = request.querySelector('[value="http-01"]')
  const dns = request.querySelector('[value="dns-01"]')
  const preview = request.querySelector('[data-zone-preview]')
  const zones = [...request.querySelectorAll('[data-zone]')].map(el => ({
    name: el.dataset.zone, provider: el.textContent
  })).sort((a, b) => b.name.length - a.name.length)

  function showZones(domains) {
    preview.hidden = !domains.length || !zones.length
    preview.replaceChildren()
    if (preview.hidden) return
    for (const domain of domains.slice(0, 100)) {
      const host = '_acme-challenge.' + domain.toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')
      const zone = zones.find(z => host === z.name || host.endsWith('.' + z.name))
      const row = document.createElement('div')
      const name = document.createElement('span')
      const result = document.createElement('span')
      name.textContent = domain
      result.textContent = zone ? zone.name + ' · ' + zone.provider : '未匹配托管域名'
      if (!zone) result.className = 'cert-warning'
      row.append(name, result)
      preview.append(row)
    }
  }

  function showRequest() {
    const choice = fields.certificate_id?.value
    const single = choice === 'new-single'
    const quick = single || choice === 'new-multi'
    if (picker) {
      request.hidden = !quick
      const pending = fields.pending_id.value !== '0'
      form.querySelector('[data-save-https]').textContent = quick ? '申请并在签发后绑定' :
        pending ? '保存设置并取消待切换' : '保存设置'
      for (const child of request.querySelectorAll('input, textarea')) child.disabled = !quick
      if (!quick) return
      restricted.hidden = domainList.hidden = single
      fields.restrict_nodes.disabled = single
      fields.domains.disabled = single
      fields.domains.required = !single
      fields.namedItem('name').required = fields.accept_terms.required = true
    }
    const domains = single ? [picker.querySelector('[value="new-single"] + span small').textContent] :
      fields.domains.value.split(/[\s,，]+/).filter(Boolean)
    const hasStar = domains.some(d => d.startsWith('*.'))
    const wildcard = picker ? !single && (hasStar || fields.restrict_nodes.checked) : fields.kind.value === 'wildcard'
    if (restricted) restricted.hidden = single || hasStar
    if (wildcard || hasStar) dns.checked = true
    http.disabled = wildcard || hasStar
    request.querySelector('[data-http-help]').hidden = !http.checked
    request.querySelector('[data-wildcard-help]').hidden = !http.disabled
    request.querySelector('[data-dns-help]').hidden = !dns.checked
    request.querySelector('[data-cert-grants]').hidden = !wildcard
    for (const input of request.querySelectorAll('[name="node_ids"]')) input.disabled = !wildcard
    showZones(domains)
  }

  if (picker) {
    const summary = picker.querySelector('summary')
    const openDetail = form.querySelector('[data-details-link]')
    const warning = form.querySelector('[data-selection-warning]')
    function selection() {
      const input = picker.querySelector('input:checked')
      if (!input) return
      const label = input.closest('label')
      summary.querySelector('[data-selection]').textContent = input.dataset.label
      openDetail.hidden = !input.dataset.details
      if (input.dataset.details) openDetail.href = input.dataset.details
      warning.textContent = [...label.querySelectorAll('.cert-warning')].map(el => el.textContent).join(' · ')
    }
    picker.addEventListener('change', () => {
      selection()
      picker.open = false
      summary.focus()
    })
    document.addEventListener('click', e => {
      if (picker.open && !picker.contains(e.target)) picker.open = false
    })
    picker.addEventListener('keydown', e => {
      if (e.key === 'Escape') { picker.open = false; summary.focus() }
    })
    selection()
  }
  fields.domains.addEventListener('input', () => {
    if (!picker && /(^|[\s,，])\*\./.test(fields.domains.value)) fields.kind.value = 'wildcard'
    showRequest()
  })
  form.addEventListener('change', showRequest)
  showRequest()
})()

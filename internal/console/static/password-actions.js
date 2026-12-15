// Keep the selected row's plaintext only for the operation requested.
async function readPassword(form, action, signal) {
  const fields = new URLSearchParams(new FormData(form))
  fields.set('credential_action', action)
  const response = await fetch(form.action, {
    method: 'POST', body: fields, headers: { Accept: 'text/plain' },
    credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', signal,
  })
  if (!response.ok || response.headers.get('Content-Type')?.split(';')[0] !== 'text/plain') {
    throw Error('Password unavailable')
  }
  return response.text()
}

function copyUsingSelection(text) {
  // On plain HTTP the Clipboard API may be unavailable.
  const focused = document.activeElement
  const field = document.createElement('textarea')
  field.readOnly = true
  field.tabIndex = -1
  field.className = 'sr-only'
  field.value = text
  document.body.append(field)
  try {
    field.focus({ preventScroll: true })
    field.select()
    field.setSelectionRange(0, field.value.length)
    if (!document.execCommand('copy')) throw Error('Copy unavailable')
  } finally {
    field.value = ''
    field.remove()
    focused?.focus({ preventScroll: true })
  }
}

async function copyPassword(read) {
  const clipboard = navigator.clipboard
  if (clipboard?.write && typeof ClipboardItem === 'function') {
    // Start the browser clipboard request while the button's user gesture is active.
    const content = read.then(text => new Blob([text], { type: 'text/plain' }))
    content.catch(() => {}) // A rejected clipboard permission may leave the item unread.
    try {
      await clipboard.write([new ClipboardItem({ 'text/plain': content })])
      return
    } catch {
      // Fall back to the platform's text-only or selection API.
    }
  }
  const text = await read
  if (clipboard?.writeText) {
    try { await clipboard.writeText(text); return } catch { /* Try selection below. */ }
  }
  copyUsingSelection(text)
}

for (const form of document.querySelectorAll('form[data-password-actions]')) {
  const label = form.dataset.credentialLabel || '密码'
  const output = form.querySelector('[data-password-output]')
  const toggleControl = form.querySelector('[data-toggle-control]')
  const toggle = form.querySelector('[data-password-toggle]')
  const slash = form.querySelector('[data-eye-slash]')
  const copy = form.querySelector('[data-password-copy]')
  const copyLink = form.querySelector('[data-copy-link]')
  const status = form.querySelector('[data-password-status]')
  let visible = toggleControl.hasAttribute('data-visible')
  let pending

  function updateToggle() {
    const title = (visible ? '隐藏' : '显示') + label
    toggle.title = title
    toggle.setAttribute('aria-label', title)
    slash.setAttribute('visibility', visible ? 'visible' : 'hidden')
  }

  function hide() {
    visible = false
    output.textContent = '********'
    updateToggle()
  }

  async function act(action) {
    if (pending) return
    if (action === 'reveal' && visible) {
      hide()
      status.textContent = label + '已隐藏。'
      return
    }
    pending = new AbortController()
    const signal = pending.signal
    form.setAttribute('aria-busy', 'true')
    status.textContent = ''
    try {
      const read = readPassword(form, action, signal)
      if (action === 'copy' || action === 'copy_link') {
        await copyPassword(read)
        if (!signal.aborted) status.textContent = (action === 'copy_link' ? '邀请链接' : label) + '已复制。'
      } else {
        const text = await read
        if (!signal.aborted) {
          output.textContent = text
          visible = true
          updateToggle()
          status.textContent = label + '已显示。'
        }
      }
    } catch {
      hide()
      if (!signal.aborted) {
        if (action === 'copy_link') {
          status.textContent = '无法复制邀请链接，请允许剪贴板访问或刷新后重试。'
        } else {
          status.textContent = action === 'copy' ? '复制失败。请点击显示' + label + '后手动复制。' : '无法读取' + label + '，请刷新页面后重试。'
        }
      }
    } finally {
      pending = undefined
      form.removeAttribute('aria-busy')
    }
  }

  updateToggle()
  toggleControl.hidden = false
  form.querySelector('[data-copy-control]').hidden = false
  form.addEventListener('submit', event => { event.preventDefault(); act('reveal') })
  copy.addEventListener('click', () => act('copy'))
  if (copyLink) {
    copyLink.hidden = false
    copyLink.addEventListener('click', () => act('copy_link'))
  }
  addEventListener('pagehide', () => {
    pending?.abort()
    hide()
    status.textContent = ''
  })
}

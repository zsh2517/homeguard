// Passwords are submitted by the native same-origin form. This script only
// reads the account status and a server-generated, same-origin OIDC URL.
const check = document.getElementById('account-check')
const manual = document.getElementById('manual-options')
const controller = new AbortController()
let manualChoice = false

// Load the widget only when the password form is opened. A successful
// automatic local account check should not contact a third party.
if (manual.querySelector('.cf-turnstile')) {
  function loadPasswordWidget() {
    if (!manual.open) return
    manual.removeEventListener('toggle', loadPasswordWidget)
    const script = document.createElement('script')
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js'
    script.async = true
    document.head.appendChild(script)
  }
  manual.addEventListener('toggle', loadPasswordWidget)
  loadPasswordWidget()
}

function showChoices(message) {
  check.classList.remove('check')
  check.textContent = message
  manual.open = true
}

manual.querySelector('summary').addEventListener('click', () => {
  manualChoice = true
  controller.abort()
  check.classList.remove('check')
  check.textContent = '请选择登录方式。'
})

async function checkAccount() {
  const timeout = setTimeout(() => controller.abort(), 3500)
  let state
  try {
    const res = await fetch(check.dataset.probe, {
      credentials: 'include', mode: 'cors', cache: 'no-store', redirect: 'error',
      referrerPolicy: 'no-referrer', signal: controller.signal,
    })
    if (res.ok) state = await res.json()
  } catch {
    // A browser may block third-party access to the provider's session.
  } finally {
    clearTimeout(timeout)
  }
  if (manualChoice) return
  if (state?.status === 'denied') {
    location.replace(check.dataset.denied)
    return
  }
  if (state?.status === 'anonymous' && state.top_level_retry === false) {
    showChoices('尚未登录账户，请选择登录方式。')
    return
  }
  // Both a recognized session and an inconclusive cookie check use prompt=none.
  // The RP omits the probe on return if the OP could not complete the exchange.
  const next = new URL(check.dataset.silent, location.origin)
  if (next.origin !== location.origin || next.pathname !== '/_gateway/login/account' || next.searchParams.get('prompt') !== 'none') {
    showChoices('请手动登录。')
    return
  }
  check.textContent = state?.status === 'available' ? '正在使用已登录账户进入站点…' : '正在确认登录会话…'
  location.replace(next.href)
}

checkAccount()

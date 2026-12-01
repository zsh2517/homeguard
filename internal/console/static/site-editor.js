// Anchor links still work without JavaScript. Track the section as the page scrolls.
const links = Array.from(document.querySelectorAll('.site-aside a[href^="#"]'))
const sections = links.map(link => document.getElementById(link.hash.slice(1)))
let pending = false
function syncSection() {
  let active = 0
  for (let i = 0; i < sections.length; i++) {
    if (sections[i].getBoundingClientRect().top < Math.min(200, innerHeight / 3)) active = i
  }
  if (scrollY > 0 && Math.ceil(innerHeight + scrollY) >= document.documentElement.scrollHeight) active = links.length - 1
  links.forEach((link, i) => {
    if (i === active) link.setAttribute('aria-current', 'location')
    else link.removeAttribute('aria-current')
  })
  pending = false
}
function onScroll() {
  if (!pending) { pending = true; requestAnimationFrame(syncSection) }
}
addEventListener('scroll', onScroll, { passive: true })
addEventListener('resize', onScroll)
syncSection()

// Fetch only the password requested. Other rows and the page source contain no plaintext.
for (const form of document.querySelectorAll('.reveal-form')) {
  const button = form.querySelector('button')
  const output = form.querySelector('output')
  function hide() {
    delete form.dataset.shown
    button.textContent = '查看密码'
    output.textContent = '********'
  }
  form.addEventListener('submit', async event => {
    event.preventDefault()
    if (form.dataset.shown) { hide(); return }
    button.disabled = true
    try {
      const res = await fetch(form.action, {
        method: 'POST', body: new URLSearchParams(new FormData(form)),
        headers: { Accept: 'text/plain' }, credentials: 'same-origin', cache: 'no-store',
      })
      if (!res.ok || !res.headers.get('Content-Type')?.startsWith('text/plain')) throw Error()
      output.textContent = await res.text()
      form.dataset.shown = 'true'
      button.textContent = '隐藏密码'
    } catch {
      output.textContent = '无法查看密码，请刷新后重试。'
    } finally {
      button.disabled = false
    }
  })
  addEventListener('pagehide', hide)
}

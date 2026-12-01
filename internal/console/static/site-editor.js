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
document.querySelector('.site-layout').addEventListener('change', onScroll)
syncSection()

const generateKey = document.getElementById('generate-identity-key')
if (generateKey && window.crypto?.getRandomValues) {
  generateKey.hidden = false
  generateKey.addEventListener('click', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32))
    const encoded = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
    document.getElementById('identity-header-key').value = encoded
    const clear = document.querySelector('input[name="clear_identity_header_key"]')
    if (clear) clear.checked = false
    document.getElementById('identity-key-status').textContent = '已生成新密钥，保存站点后可查看和复制。'
  })
}

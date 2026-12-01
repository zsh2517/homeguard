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

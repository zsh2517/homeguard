const options = document.getElementById('export-options')
const preset = options.elements.preset
const certificate = document.getElementById('cert-paths')
const result = document.getElementById('export-result')

function showCertificateInput() {
  const usesCertificate = preset.selectedOptions[0]?.hasAttribute('data-cert')
  certificate.hidden = !usesCertificate
  options.elements.cert_paths.required = usesCertificate
}
preset.addEventListener('change', showCertificateInput)
showCertificateInput()

const selectionActions = document.getElementById('site-selection-actions')
if (selectionActions) {
  selectionActions.hidden = false
  for (const button of selectionActions.querySelectorAll('button')) {
    button.addEventListener('click', () => {
      for (const site of options.querySelectorAll('input[name="site_ids"]')) {
        site.checked = button.dataset.select === 'all'
      }
      options.dispatchEvent(new Event('input'))
    })
  }
}

if (result) {
  const copy = document.getElementById('copy-config')
  const config = document.getElementById('proxy-config')
  const status = document.getElementById('copy-status')
  document.getElementById('copy-control').hidden = false
  copy.addEventListener('click', async () => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(config.value)
      } else {
        config.focus()
        config.select()
        if (!document.execCommand('copy')) throw Error('Clipboard unavailable')
      }
      status.textContent = '已复制配置。'
    } catch {
      config.focus()
      config.select()
      status.textContent = '已选中配置，可使用系统复制快捷键。'
    }
  })
  options.addEventListener('input', () => { result.hidden = true })
}

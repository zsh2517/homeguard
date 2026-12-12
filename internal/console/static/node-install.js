(() => {
  const command = document.getElementById('node-install-command')
  const control = document.getElementById('install-copy-control')
  const copy = document.getElementById('copy-install-command')
  const status = document.getElementById('install-copy-status')
  const options = document.getElementById('install-options')
  const result = document.getElementById('install-result')

  if (options) {
    function updateFields() {
      const action = options.elements.namedItem('action').value
      const show = {
        service: action === 'service' || action === 'service-only',
        run: action === 'run',
        runtime: action !== 'download',
        custom: action !== 'download' && options.elements.account.value === 'custom'
      }
      for (const label of options.querySelectorAll('[data-install-field]')) {
        label.hidden = !show[label.dataset.installField]
        label.querySelector('input,select').disabled = label.hidden
      }
      options.elements.service_user.required = show.custom
    }
    function changed() {
      updateFields()
      if (!result || result.hidden) return
      result.hidden = true
      document.getElementById('install-stale').hidden = false
      command.value = ''
      copy.disabled = true
    }
    options.addEventListener('input', changed)
    options.addEventListener('change', changed)
    updateFields()
  }

  if (command && control && copy && status) {
    control.hidden = false
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(command.value)
        status.textContent = '已复制安装命令。'
      } catch {
        if (result?.hidden) return
        command.focus()
        command.select()
        status.textContent = '已选中安装命令，可使用系统复制快捷键。'
      }
    })
  }
})()

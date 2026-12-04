const command = document.getElementById('node-install-command')
const control = document.getElementById('install-copy-control')
const copy = document.getElementById('copy-install-command')
const status = document.getElementById('install-copy-status')

if (command && control && copy && status) {
  control.hidden = false
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(command.value)
      status.textContent = '已复制安装命令。'
    } catch {
      command.focus()
      command.select()
      status.textContent = '已选中安装命令，可使用系统复制快捷键。'
    }
  })
}

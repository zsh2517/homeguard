// npx --yes --package=jsdom@26.1.0 -c "node internal/console/testdata/l4-dom-smoke.cjs"
// Exercise the real editor scripts against a stubbed console endpoint. Keep
// browser navigation and PostgreSQL integration separate from this DOM check.
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const assert = require('node:assert/strict')
const { JSDOM } = require(require.resolve('jsdom', { paths: process.env.PATH.split(path.delimiter) }))
const tpl = (file) => fs.readFileSync(path.resolve(__dirname, '../templates/' + file + '.html'), 'utf8')
const read = (file) => fs.readFileSync(path.resolve(__dirname, '../static/' + file + '.js'), 'utf8')
const id = 7
const config = {
  Nodes: [
    {
      ID: id,
      Name: '<test>',
      Revision: 42,
      Applied: 42,
      Online: true,
      Policy: {
        http: ':80',
        control: ':80',
        https: ':443',
        more_http: true,
        more_https: true,
        allowed_ports: '8080,8800-8899',
        secure: true
      },
      Domains: ['svc.example.com'],
      Paused: [
        {
          kind: 'extra',
          address: ':9988',
          rules: [{ action: 'forward', feature: 'socks5', target: { address: 'localhost:1080' } }]
        }
      ],
      Fallback: { http_url: 'https://test:1234' },
      Config: {
        listeners: [
          { kind: 'http', address: ':80', rules: [{ action: 'homeguard-http' }] },
          { kind: 'https', address: ':443', tls: [{ action: 'homeguard-https' }] }
        ]
      }
    }
  ],
  Features: [
    { id: 'http', kind: 'http', name: 'HTTP' },
    { id: 'socks5', kind: 'socks5', name: 'SOCKS5' }
  ],
  Certificates: ['server', 'trust', 'client'].map((Kind, i) => ({
    ID: i + 12,
    Kind,
    Usable: true,
    Name: Kind,
    HasKey: true
  })),
  FeatureRevision: 1
}
const asyncTick = () => new Promise((r) => setImmediate(r))
function context(view, route) {
  const raw =
    view === 'graph'
      ? tpl('node-settings').match(/<details class="card l4-panel"[^]*?<\/details>/)[0]
      : tpl('l4')
  const markup = raw
    .replace(
      /{% if view == 'features' %}([^]*?){% else %}([^]*?){% endif %}/g,
      view === 'features' ? '$1' : '$2'
    )
    .replace(/{% include "\/l4-editor\.html" %}/, tpl('l4-editor'))
    .replace(/{% include "\/csrf\.html" %}/g, tpl('csrf'))
    .replaceAll('{{ node.ID }}', '7')
    .replaceAll('{{ csrf_token }}', 'csrf')
    .replaceAll('{{ view }}', view)
  const dom = new JSDOM(markup, { runScripts: 'outside-only', url: 'http://localhost' + route })
  const win = dom.window
  const problems = []
  win.TextEncoder = TextEncoder
  win.structuredClone = structuredClone
  win.HTMLElement.prototype.scrollIntoView = () => {}
  win.HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  win.HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
  win.confirm = () => true
  win.addEventListener('error', (e) => problems.push(e.message))
  win.fetch = async (url, init) => {
    if (url === '/l4/config') return Response.json(config)
    assert.equal(init.method, 'POST')
    assert.equal(init.body.get('csrf_token'), 'csrf')
    const node = config.Nodes[0]
    if (url === 'http://localhost/nodes/7/l4') {
      assert.equal(init.body.get('revision'), String(node.Revision))
      assert.equal(init.body.get('discard_paused'), node.Revision === 42 ? null : '1')
      if (init.body.get('discard_paused') === '1') node.Paused = []
      node.Config = JSON.parse(init.body.get('config'))
      node.Revision++
      node.Applied = node.Revision
    } else {
      assert.equal(url, 'http://localhost/l4/features')
      assert.equal(init.body.get('revision'), String(config.FeatureRevision))
      config.Features = JSON.parse(init.body.get('config'))
      config.FeatureRevision++
    }
    return new Response(null, { status: 204 })
  }
  for (const script of ['l4-model', 'l4-editor', 'l4'])
    vm.runInContext(read(script), dom.getInternalVMContext())
  const get = (sel) => win.document.querySelector(sel)
  const all = (sel) => Array.from(win.document.querySelectorAll(sel))
  function set(el, value) {
    el.value = value
    for (const k of ['input', 'change']) el.dispatchEvent(new win.Event(k, { bubbles: true }))
  }
  function control(title) {
    const parent = all('dialog label').find(
      (l) => l.firstChild?.textContent === title && !l.closest('[hidden]')
    )
    if (!parent)
      throw Error(
        title +
          ' not found, visible fields: ' +
          all('dialog label')
            .filter((e) => !e.closest('[hidden]'))
            .map((l) => l.textContent)
            .join(' | ')
      )
    return parent.querySelector('input,select,textarea')
  }
  async function submit() {
    const form = get('dialog form')
    if (!form.checkValidity())
      throw Error(
        'invalid ' +
          all('dialog :invalid')
            .map((e) => e.parentNode.textContent)
            .join(' | ')
      )
    get('dialog [type=submit]').click()
    await asyncTick()
    assert.ok(!get('dialog').open, get('dialog .error').textContent)
    assert.deepEqual(problems, [])
  }
  const close = () => {
    assert.deepEqual(problems, [])
    win.close()
  }
  return { win, close, set, get, all, control, submit, problems }
}
async function run() {
  const c = context('graph', '/nodes/7/settings#l4')
  const { get, all, set, control, submit } = c
  await asyncTick()
  assert.equal(get('.l4-message').textContent, '')
  assert.equal(get('[data-listener]').value, ':80')
  assert.match(get('.l4-inlet').textContent, /HTTP\/2 和 gRPC.*GET.*十六进制/)
  assert.match(get('[data-paused-list]').textContent, /:9988.*SOCKS5/)
  assert.equal(get('[data-discard-paused]').checked, false)
  get('[data-discard-paused]').click()
  assert.equal(get('.l4-commit').hidden, false)
  get('[data-discard]').click()
  assert.equal(get('[data-discard-paused]').checked, false)
  assert.equal(get('.l4-commit').hidden, true)
  set(get('[data-listener]'), ':443')
  assert.ok(get('.l4-tls .l4-rule').textContent.includes('不可删除'))
  get('.l4-tls .l4-stage-name').click()
  set(control('匹配域名'), 'svc.example.com')
  set(control('客户端提议的 ALPN'), 'some')
  set(control('匹配协议'), 'mqtt')
  set(control('上游地址'), '127.0.0.1:8883')
  await submit()
  assert.ok(get('.l4-warning'))
  get('[aria-label="上移第 2 项"]').click()
  assert.match(get('.l4-tls .l4-rule').textContent, /mqtt/)
  get('.l4-tls .l4-stage-name').click()
  set(control('处理动作'), 'terminate')
  set(control('匹配域名'), 'iot.example.com')
  set(control('服务器证书'), '12')
  set(control('服务端支持的 ALPN（按协商顺序）'), 'mqtt, h2')
  await submit()
  get('.l4-inner .l4-stage-name').click()
  set(control('实际协商的 ALPN'), 'some')
  set(control('匹配协议'), 'mqtt')
  set(control('上游地址'), '127.0.0.1:8777')
  all('dialog label')
    .find((x) => x.textContent === '新建回源 TLS')
    .querySelector('input')
    .click()
  set(control('信任证书 / CA'), '13')
  set(control('客户端证书'), '14')
  await submit()
  get('.l4-inner [data-position="tls.2.empty"] .l4-content').click()
  set(control('上游地址'), 'localhost:8889')
  await submit()
  get('[data-add-listener]').click()
  set(control('监听地址'), '[::1]:8800')
  set(control('入口模式'), 'direct')
  set(control('入站 PROXY protocol'), 'auto')
  set(control('可信前置来源'), '::1,127.0.0.1')
  set(control('上游地址'), '[::1]:1883')
  await submit()
  get('[data-l4-save] [type=submit]').click()
  await asyncTick()
  assert.match(get('.l4-message').textContent, /已保存/)
  const l = config.Nodes[0].Config.listeners
  assert.equal(l[1].tls[0].alpn[0], 'mqtt')
  assert.equal(l[1].tls[1].action, 'homeguard-https')
  assert.equal(l[1].tls[2].inner[0].target.trust, '13')
  assert.equal(l[1].tls[2].inner[0].target.client_cert, '14')
  assert.equal(l[1].tls[2].empty.address, 'localhost:8889')
  assert.equal(l[2].direct.address, '[::1]:1883')
  assert.equal(l[2].trusted.length, 2)
  c.close()
  const list = context('list', '/l4?node_id=7')
  await asyncTick()
  assert.equal(list.get('.l4-message').textContent, '')
  list.set(list.get('[data-search]'), 'svc.example.com')
  assert.equal(list.all('tbody tr').length, 1)
  list.get('.l4-sort').click()
  const target = list.get('tbody tr a').href
  assert.ok(target.endsWith('position=tls.0&revision=43#l4'), target)
  list.close()
  const located = context('graph', new URL(target).pathname + new URL(target).search + '#l4')
  await asyncTick()
  assert.equal(located.get('.l4-highlight').dataset.position, 'tls.0')
  located.close()
  const ff = context('features', '/l4/features')
  await asyncTick()
  assert.match(ff.get('.l4-refs').textContent, /:9988.*已暂停/)
  const pausedURL = new URL(ff.get('.l4-refs a').href)
  const paused = context('graph', pausedURL.pathname + pausedURL.search + pausedURL.hash)
  await asyncTick()
  assert.equal(paused.get('.l4-highlight').dataset.position, 'paused.0.rules.0')
  assert.ok(paused.get('[data-paused-list] details').open)
  paused.get('[data-discard-paused]').click()
  paused.get('[data-l4-save] [type=submit]').click()
  await asyncTick()
  assert.equal(config.Nodes[0].Paused.length, 0)
  assert.equal(paused.get('.l4-paused').hidden, true)
  paused.close()
  ff.get('[data-add-feature]').click()
  ff.set(ff.control('特征名称'), 'SSH')
  ff.set(ff.control('匹配内容'), '53 53 48 2d')
  await ff.submit()
  assert.equal(config.Features[2].value, '5353482d')
  ff.close()
  console.log('DOM smoke OK')
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})

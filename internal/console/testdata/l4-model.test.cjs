// Run with node --test internal/console/testdata/l4-model.test.cjs
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const model = vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, '../static/l4-model.js'), 'utf8') + '\nl4Model', {URLSearchParams, TextEncoder})

const features = new Map([
  ['http', {id: 'http', kind: 'http', name: 'HTTP'}],
  ['socks5', {id: 'socks5', kind: 'socks5', name: 'SOCKS5'}],
  ['ssh', {id: 'ssh', kind: 'text', value: 'SSH-', name: 'SSH'}],
  ['partial', {id: 'partial', kind: 'hex', value: '5353', name: 'SS'}]
])
function node() {
  return {
    ID: 9, Name: 'edge', Revision: 7, Applied: 7, Online: true, Domains: ['service.example.com', 'a.b.example.com'],
    Policy: {http: ':80', https: ':443', more_https: true, more_http: false, allowed_ports: '8800-8899'},
    Fallback: {http_url: 'http://legacy.example.com', https_addr: 'fallback.test:443', proxy_protocol: 'v2'},
    Config: {listeners: [
      {kind: 'http', address: ':80', rules: [{action: 'homeguard-http'}]},
      {kind: 'https', address: ':443', tls: [
        {action: 'forward', sni: 'service.example.com', alpn: ['mqtt'], target: {address: 'broker.test:8883'}},
        {action: 'homeguard-https'},
        {action: 'terminate', sni: 'mix.example.com', certificate: '1', negotiate: ['mqtt', 'h2'], inner: [
          {action: 'homeguard-http'}, {action: 'forward', alpn: ['mqtt'], target: {address: 'up.test:443', tls: true, client_cert: '7', trust: '2'}}
        ], unknown: {address: 'legacy.test:1234'}}
      ]},
      {kind: 'extra', address: '[::1]:8800', direct: {address: '[::1]:8888', tls: true, insecure: true}}
    ]}
  }
}

test('flat projection has stable links and never mutates the applied order', () => {
  const n = node()
  const prev = JSON.stringify(n)
  const projection = model.allRows([n], features)
  projection.sort((a, b) => a.key.localeCompare(b.key))
  assert.equal(JSON.stringify(n), prev)
  const mqtt = projection.find(row => row.key === 'tls.2.inner.1')
  assert.equal(mqtt.branch, 'TLS #3 · 卸载后首包')
  assert.equal(mqtt.action, 'TLS 回源')
  assert.ok(!mqtt.warning)
  assert.deepEqual(Array.from(model.certRefs(mqtt)), ['7', '2'])
  assert.match(model.url(n, ':443', mqtt.key), /listen=%3A443&position=tls.2.inner.1&revision=7#l4$/)
  const direct = projection.find(row => row.key === 'direct')
  assert.equal(direct.target.address, '[::1]:8888')
  assert.match(direct.action, /跳过校验/)
  assert.equal(projection.filter(r => r.listener.kind === 'extra').length, 1)
})

test('website handlers stay protected only on their original listener', () => {
  const n = node(), [a, b] = n.Config.listeners
  assert.equal(model.extensible(n, a), false)
  assert.equal(model.extensible(n, b), true)
  const first = model.build(n, a, features)
  assert.equal(first.groups.length, 1)
  assert.ok(first.rows[0].permanent)
  assert.equal(first.rows[1].target.address, n.Fallback.http_url)
  b.rules = [{action: 'homeguard-http'}]
  const next = model.build(n, b, features)
  assert.equal(next.groups.length, 2)
  assert.equal(next.rows[0].permanent, false)
  assert.ok(next.rows.find(row => row.key === 'tls.1').permanent)
})

test('reordering updates warnings including wildcard, explicit absent and offered ALPN lists', () => {
  const n = node(), listener = n.Config.listeners[1]
  const tls = () => model.build(n, listener, features).groups.find(scope => scope.phase === 'tls').rules
  assert.match(tls()[1].warning, /第 1 项/)
  listener.tls.unshift(listener.tls.splice(1, 1)[0])
  assert.match(tls()[1].warning, /第 1 项/)
  listener.tls.push({action: 'forward', sni: '-', alpn: ['-']})
  assert.ok(!tls()[3].warning)
  listener.tls.push({action: 'forward', sni: '*.example.com'})
  assert.match(tls()[4].warning, /第 1 项/)
  listener.tls[0].disabled = true
  listener.tls[4].alpn = ['h2']
  assert.match(tls()[4].warning, /第 2 项/)
  listener.tls[2].disabled = true
  listener.tls[4].alpn = ['-']
  assert.equal(tls()[4].warning, undefined)
})

test('nested fallbacks belong to their own branch and inherited TLS fallback requires web HTTPS', () => {
  const n = node(), listener = n.Config.listeners[1]
  const lookup = key => model.build(n, listener, features).rows.find(r => r.key === key)
  assert.equal(lookup('tls_fallback').target.address, 'fallback.test:443')
  assert.equal(lookup('tls_fallback').target.proxy, 'v2')
  assert.equal(lookup('tls.2.empty').target.address, 'legacy.test:1234')
  assert.ok(lookup('tls.2.empty').linked)
  assert.ok(!lookup('empty').target)
  lookup('tls.2.empty').owner.empty = {address: 'no-data.test:11'}
  assert.ok(!lookup('tls.2.empty').linked)
  assert.equal(lookup('tls.2.unknown').target.address, 'legacy.test:1234')
  listener.tls[1].disabled = true
  assert.ok(!lookup('tls_fallback').target)
  listener.tls_fallback = {address: 'custom.test:123'}
  assert.equal(lookup('tls_fallback').target.address, 'custom.test:123')
})

test('feature disabling propagates to references and removes inapplicable shadow warnings', () => {
  const n = node(), listener = n.Config.listeners[1]
  listener.rules = [{action: 'forward', feature: 'partial'}, {action: 'forward', feature: 'ssh'}]
  const local = new Map(features)
  const rows = () => model.build(n, listener, local).groups[0].rules
  assert.match(rows()[1].warning, /第 1 项/)
  local.set('partial', {...local.get('partial'), disabled: true})
  assert.ok(rows()[0].featureOff)
  assert.ok(!rows()[1].warning)
  listener.disabled = true
  assert.ok(model.build(n, listener, local).rows.every(row => row.disabled))
})

test('shared control reserves only HTTP-like traffic, including partial text, hex and the h2c preface', () => {
  const local = new Map(features)
  local.set('text-get', {id: 'text-get', kind: 'text', value: 'GET /path'})
  local.set('hex-get', {id: 'hex-get', kind: 'hex', value: '4745'})
  local.set('h2c', {id: 'h2c', kind: 'hex', value: '50524920'})
  const n = node(), listener = n.Config.listeners[0]
  n.Policy.more_http = true
  n.httpFeatures = model.httpFeatures(local, ['GET ', 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'])
  listener.rules.unshift(...['text-get', 'hex-get', 'h2c', 'http', 'ssh'].map(feature => ({action: 'forward', feature})))
  const rows = () => model.build(n, listener, local).groups[0].rules
  assert.ok(!rows()[0].warning)
  assert.match(rows().at(-1).warning, /第 1 项/)
  n.Policy.control = n.Policy.http
  for (const row of rows().slice(0, 4)) assert.match(row.warning, /保留明文 HTTP/)
  assert.ok(!rows()[4].warning)
  assert.match(rows().at(-1).warning, /始终优先/)
})

test('paused rules retain certificate, feature and location references outside active configuration', () => {
  const n = node()
  n.Paused = [{kind: 'extra', address: ':9900', tls: [
    {action: 'terminate', certificate: '8', inner: [{action: 'forward', feature: 'ssh', target: {address: 'localhost:22'}}]},
    {action: 'homeguard-https'}
  ], unknown: {address: 'origin.test:8883', tls: true, trust: '9'}}]
  const paused = model.allRows([n], features).filter(row => row.paused)
  assert.deepEqual(Array.from(paused.flatMap(model.certRefs)).sort(), ['8', '9'])
  assert.ok(!paused.some(row => row.linked))
  const ref = paused.find(row => row.rule?.feature === 'ssh')
  assert.match(model.url(n, ref.listener.address, ref.key), /listen=%3A9900&position=paused.0.tls.0.inner.0/)
  assert.ok(!n.Config.listeners.some(l => l.address === ':9900'))
})

test('never show old nodes or unacknowledged changes as applied', () => {
  const n = node()
  assert.match(model.nodeStatus(n)[0], /已生效/)
  n.Revision++
  assert.match(model.nodeStatus(n)[0], /等待节点/)
  n.Issue = '已收窄端口授权'
  assert.match(model.nodeStatus(n)[0], /已收窄端口授权/)
  n.Policy.http = ''
  assert.doesNotMatch(model.nodeStatus(n)[0], /已生效/)
})

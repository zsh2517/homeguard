const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

function inputFor(name) {
  const field = new EventTarget()
  let onChange
  const input = {
    hidden: true, dataset: { pkiFile: name },
    form: { elements: { namedItem: key => key === name && field } },
    addEventListener(type, callback) {
      assert.equal(type, 'change')
      onChange = callback
    },
    setCustomValidity(message) { this.message = message },
    reportValidity() { this.reported = true }
  }
  const document = { querySelectorAll(selector) {
    assert.equal(selector, '[data-pki-file]')
    return [input]
  } }
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../static/pki.js'), 'utf8'), { document, Event })
  assert.equal(input.hidden, false)
  return { input, field, change(file) {
    input.files = file ? [file] : []
    return onChange()
  } }
}

test('read selected PEM, notify the form and clear cancelled or oversize uploads', async () => {
  for (const name of ['chain', 'key']) {
    const { field, input, change } = inputFor(name)
    let events = 0
    field.addEventListener('input', () => events++)
    const pem = '-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n'
    const file = new File([pem], 'leaf.pem')
    await change(file)
    assert.equal(events, 1)
    assert.equal(field.value, pem)
    assert.equal(input.message, '')
    await change(null)
    assert.equal(field.value, '')
    await change(new File([new Uint8Array(160 * 1024 + 1)], 'big.pem'))
    assert.match(input.message, /160 KiB/)
    assert.equal(input.reported, true)
    assert.equal(field.value, '')
    assert.equal(events, 1)
  }
})

test('a slow or failed earlier read cannot invalidate the latest selection', async () => {
  for (const fail of [true, false]) {
    const { input, field, change } = inputFor('chain')
    const old = Promise.withResolvers()
    const pending = change({size: 10, text: () => old.promise})
    assert.match(input.message, /正在读取/)
    await change(new File(['current'], 'current.pem'))
    if (fail) old.reject(new Error('previous file gone'))
    else old.resolve('outdated')
    await pending
    assert.equal(input.message, '')
    assert.equal(field.value, 'current')
    assert.ok(!input.reported)
  }
})

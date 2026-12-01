import { expect, test } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { App } from './App'

test('renders the project entry point', () => {
  expect(renderToStaticMarkup(<App />)).toContain('homelab-gateway')
})

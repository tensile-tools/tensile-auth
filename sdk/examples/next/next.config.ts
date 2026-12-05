import path from 'node:path'
import type { NextConfig } from 'next'

// The example imports @tensile-tools/auth from ../../src through tsconfig paths,
// and the browser client from ../../../client through the SDK's
// node_modules, so the workspace root is the repository.
const root = path.resolve(import.meta.dirname, '../../..')

const config: NextConfig = {
  turbopack: { root },
  outputFileTracingRoot: root,
}

export default config

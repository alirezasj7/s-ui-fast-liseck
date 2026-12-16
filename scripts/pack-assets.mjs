// Pack only the release staging directory. Keep the Vite preview usable.
import { readdirSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs'
import { gzipSync } from 'node:zlib'

const dir = new URL('../web/html/assets/', import.meta.url)
for (const name of readdirSync(dir)) {
  if (!/^[\w.-]+\.(js|css)$/.test(name)) continue
  const file = new URL(name, dir)
  const source = readFileSync(file)
  const compressed = gzipSync(source, { level: 9 })
  if (compressed.length >= source.length) continue
  writeFileSync(new URL(name + '.gz', dir), compressed)
  unlinkSync(file)
}

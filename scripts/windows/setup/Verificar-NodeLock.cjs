const fs = require('node:fs')

const lock = JSON.parse(fs.readFileSync('package-lock.json', 'utf8'))
const mismatches = []

for (const [directory, entry] of Object.entries(lock.packages)) {
  if (!directory) continue
  const manifest = directory + '/package.json'
  if (!fs.existsSync(manifest)) {
    if (entry.optional) continue
    mismatches.push('falta ' + directory)
  } else if (JSON.parse(fs.readFileSync(manifest, 'utf8')).version !== entry.version) {
    mismatches.push('version distinta en ' + directory)
  }
}

if (mismatches.length) {
  console.error(`${mismatches.length} diferencias con package-lock.json. ${mismatches.slice(0, 5).join(', ')}`)
  process.exitCode = 1
}

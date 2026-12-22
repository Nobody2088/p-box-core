'use strict'
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { pipeline } = require('node:stream/promises')
const prefix = Buffer.from('P-BOX-core-update-v1\0')
const targets = ['darwin-arm64', 'darwin-x64', 'win32-arm64', 'win32-x64']
const versionPattern = /^(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/
const maxSize = 512 * 1024 * 1024

function validate(m) {
  if (!m || m.schema !== 1 || typeof m.version !== 'string' || !versionPattern.test(m.version) ||
      (m.revision !== undefined && (!Number.isSafeInteger(m.revision) || m.revision < 1)) || !targets.includes(m.target) || m.file !== 'P-BOX-Core-' + m.version + '-' + m.target + '.zip' ||
      !Number.isSafeInteger(m.size) || m.size <= 0 || m.size > maxSize ||
      typeof m.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(m.sha256)) throw Error('Invalid manifest')
  return m
}
function verify(envelope, publicKey) {
  if (!envelope || typeof envelope.payload !== 'string' || envelope.payload.length > 4096 ||
      typeof envelope.signature !== 'string' || envelope.signature.length !== 88) throw Error('Invalid envelope')
  const raw = Buffer.from(envelope.payload, 'base64')
  const signature = Buffer.from(envelope.signature, 'base64')
  if (signature.length !== 64 || signature.toString('base64') !== envelope.signature ||
      raw.toString('base64') !== envelope.payload ||
      !crypto.verify(null, Buffer.concat([prefix, raw]), publicKey, signature)) throw Error('Signature verification failed')
  return validate(JSON.parse(raw.toString('utf8')))
}
async function digest(file) {
  const hash = crypto.createHash('sha256')
  await pipeline(fs.createReadStream(file), hash)
  return hash.digest('hex')
}
async function checkFile(file, manifest) {
  validate(manifest)
  const stat = await fs.promises.lstat(file)
  if (!stat.isFile() || stat.size !== manifest.size || await digest(file) !== manifest.sha256) throw Error('Package mismatch')
}
async function run(args) {
  const pub = fs.readFileSync(path.join(__dirname, 'release-public.pem'))
  const [op, file, version, target, key] = args
  if (op === 'verify' && args.length === 3) {
    const m = verify(JSON.parse(fs.readFileSync(version, 'utf8')), pub)
    await checkFile(file, m)
    console.log('Verified', m.version, m.target)
    return
  }
  if (op !== 'sign' || args.length !== 5) throw Error('See README for sign and verify usage')
  const stat = await fs.promises.lstat(file)
  if (!stat.isFile() || stat.size > maxSize) throw Error('Invalid package')
  const m = validate({schema:1, revision:1, version, target, file:path.basename(file), size:stat.size, sha256:await digest(file)})
  const bytes = Buffer.from(JSON.stringify(m))
  const secret = crypto.createPrivateKey(fs.readFileSync(key))
  if (secret.asymmetricKeyType !== 'ed25519') throw Error('Use an Ed25519 key')
  const out = {payload:bytes.toString('base64'), signature:crypto.sign(null, Buffer.concat([prefix, bytes]), secret).toString('base64')}
  verify(out, pub)
  fs.writeFileSync('manifest-' + target + '.json', JSON.stringify(out) + '\n', {flag:'wx'})
}
module.exports = {verify, checkFile, versionPattern, maxSize}
if (require.main === module) run(process.argv.slice(2)).catch(e => {console.error(e.message); process.exitCode = 1})

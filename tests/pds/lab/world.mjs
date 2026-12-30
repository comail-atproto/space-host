// The outside world of the lab: DNS, the PLC directory, and the account that
// publishes Comail's permission names. It listens on the address of a public
// DNS server, because some PDSs always ask that one.
import dgram from 'node:dgram'
import fs from 'node:fs'
import path from 'node:path'
import dns from 'dns-packet'
import { TestPlc } from '@atproto/dev-env'

const { WEB = '8.8.8.2', LEXICONS = '/lexicons/email/atmos', NAMES = 'https://names.lab.comail.at', UNPUBLISHED = '' } = process.env
let namesDID = ''

const socket = dgram.createSocket('udp4')
socket.on('message', (message, peer) => {
  const { id, questions } = dns.decode(message)
  const answers = questions.flatMap(({ name, type }) => {
    if (type === 'A') return [{ name, type, ttl: 5, data: WEB }]
    if (type === 'TXT' && namesDID && name.toLowerCase() === '_lexicon.atmos.email') return [{ name, type, ttl: 5, data: `did=${namesDID}` }]
    return []
  })
  socket.send(dns.encode({ type: 'response', id, flags: dns.AUTHORITATIVE_ANSWER, questions, answers }), peer.port, peer.address)
})
socket.bind(53)
await TestPlc.create({ port: 2582 })

const post = async (method, body, token) => {
  const response = await fetch(`${NAMES}/xrpc/${method}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) }, body: JSON.stringify(body) })
  if (!response.ok) throw new Error(`${method}: ${response.status} ${await response.text()}`)
  return response.json()
}
for (let wait = 0; ; wait++) {
  const up = await fetch(`${NAMES}/xrpc/_health`).then((r) => r.ok, () => false)
  if (up) break
  if (wait > 120) throw new Error('the names PDS did not start')
  await new Promise((resolve) => setTimeout(resolve, 500))
}
const owner = await post('com.atproto.server.createAccount', { handle: 'comail.names.lab.comail.at', email: 'names@lab.comail.at', password: 'lab-pass-1' })
const skip = new Set(UNPUBLISHED.split(',').filter(Boolean))
for (const file of fs.readdirSync(LEXICONS).filter((name) => name.endsWith('.json'))) {
  const schema = JSON.parse(fs.readFileSync(path.join(LEXICONS, file)))
  if (skip.has(schema.id)) continue
  await post('com.atproto.repo.putRecord', { repo: owner.did, collection: 'com.atproto.lexicon.schema', rkey: schema.id, validate: false, record: { $type: 'com.atproto.lexicon.schema', ...schema } }, owner.accessJwt)
}
namesDID = owner.did
fs.writeFileSync('/tmp/ready', owner.did)
console.log('ready', owner.did)

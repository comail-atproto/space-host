// Makes accounts from before Spaces with an older reference PDS, for another
// PDS that uses the same folder.
import { writeFileSync } from 'node:fs'
import './reference.mjs'

const members = []
for (let i = 0; i < 20; i++) {
  const handle = `older${i}.pds.lab.comail.at`
  const response = await fetch('http://127.0.0.1:3000/xrpc/com.atproto.server.createAccount', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ handle, email: `older${i}@example.com`, password: 'lab-pass-1' }) })
  if (!response.ok) throw new Error(`create account: ${response.status} ${await response.text()}`)
  members.push({ did: (await response.json()).did, handle })
}
writeFileSync('/data/members.json', JSON.stringify(members))

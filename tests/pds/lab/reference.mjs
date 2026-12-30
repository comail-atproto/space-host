// Runs the reference PDS from npm. All settings come from the environment, as
// in its own image.
import { createRequire } from 'node:module'
const { VERSION_DIR = import.meta.dirname, SIGN_IN_ORIGIN } = process.env
const { PDS, envToCfg, envToSecrets, readEnv } = await import(createRequire(`${VERSION_DIR}/package.json`).resolve('@atproto/pds'))
const env = readEnv()
const config = envToCfg(env)
// Some hosts sign members in on a server of its own.
if (SIGN_IN_ORIGIN) config.oauth.issuer = SIGN_IN_ORIGIN
await (await PDS.create(config, envToSecrets(env))).start()
console.log('reference PDS started')

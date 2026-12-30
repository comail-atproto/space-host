// approve.mjs URL IDENTIFIER PICTURE: signs in at the member's PDS and allows
// what Comail asks for. It prints the address that the PDS sent the member back
// to, and how many permission screens the member saw.
import { chromium } from 'playwright-core'
const [url, identifier, picture] = process.argv.slice(2)
const allow = /^(authorize|allow|accept|approve|grant access|continue to|yes)/i
const browser = await chromium.launch({ args: ['--no-sandbox'] })
const page = await (await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1100 } })).newPage()
let back = '', screens = 0
const seen = []
// The first address at Comail is the PDS's answer.
page.on('request', (request) => { if (!back && request.url().startsWith('https://inbox.comail.at/oauth/') && request.isNavigationRequest()) back = request.url() })
await page.goto(url)
for (const until = Date.now() + 45000; !back && Date.now() < until; await page.waitForTimeout(150)) {
  try {
    const password = page.locator('input[type=password]:visible').first()
    if (await password.isVisible()) {
      const name = page.locator('input:visible:not([type=password]):not([type=checkbox]):not([type=hidden]):not([readonly]):not([disabled])').first()
      if (await name.isVisible() && !(await name.inputValue())) await name.fill(identifier, { timeout: 2000 })
      if (!(await password.inputValue())) { await password.fill('lab-pass-1', { timeout: 2000 }); await password.press('Enter', { timeout: 2000 }) }
      continue
    }
    const button = page.getByRole('button', { name: allow }).first()
    if (await button.isVisible() && await button.isEnabled()) {
      const text = (await page.locator('body').innerText()).replace(/\s+/g, ' ')
      if (seen.at(-1) !== text) { seen.push(text); screens++; await page.screenshot({ path: `${picture}-${screens}.png`, fullPage: true }) }
      await button.click({ timeout: 2000 })
      await page.waitForTimeout(700)
    }
  } catch {}
}
const text = back ? '' : (await page.locator('body').innerText()).replace(/\s+/g, ' ').slice(0, 500)
if (!back) await page.screenshot({ path: `${picture}-stuck.png`, fullPage: true })
console.log(JSON.stringify({ back, screens, stuck: text, at: page.url(), consent: seen }))
await browser.close()

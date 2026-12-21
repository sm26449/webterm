// Auditul de derulare orizontală (3.12.2). Pagina nu are voie să se mişte lateral: nici documentul,
// nici un container care taie (`overflow: hidden/clip`).
//
// De ce există: 3.12.1 şi 3.12.2 au reparat două cauze diferite ale aceluiaşi simptom („aplicaţia
// alunecă spre stânga"), iar niciun test nu le prindea. Auditul mobil verifică telefoane cu un tab
// sau două; bug-ul apărea pe DESKTOP, cu MULTE tab-uri: eticheta sr-only (absolută) din fiecare tab
// nu avea strămoş poziţionat, scăpa de orice `overflow` şi lăţea documentul de ~4 ori.
//
// Ce face: trei lăţimi (1036, 1600, telefon), N tab-uri deschise, apoi apasă FIECARE buton
// nedistructiv din afara terminalului (un nivel, plus butoanele din dialogul/meniul deschis), cu
// pagina reîncărcată curat între ele. După fiecare pas: wheel orizontal în patru puncte şi o
// parcurgere cu Tab (focusul face scrollIntoView). Măsoară:
//   - documentul mai lat decât ecranul, sau derulat lateral;
//   - elemente absolute/fixe raportate la pagină care ies din ecran (tiparul sr-only);
//   - un container care taie, dar a fost deplasat (scrollLeft ≠ 0);
//   - un container `overflow: hidden` cu un element focusabil dincolo de margine (focusul l-ar muta).
//
// Rulează după e2e-session (are nevoie de contul lui şi de un host online). Creează sesiunile de
// care are nevoie şi le închide la final (plafonul e 32 de sesiuni pe host).
// Ieşire: 0 curat · 1 probleme găsite · 2 unealta n-a putut audita (login, host, acoperire prea mică).
// Ultima linie: `HSCROLL-SUMMARY findings=N views=… coverage=…`.
import { mkdirSync, writeFileSync } from 'node:fs'
import { chromium, devices } from 'playwright'

const BASE = process.argv[2] ?? 'http://127.0.0.1:8000'
const OUT = process.argv[3] ?? '/tmp/wt-hscroll'
const EMAIL = process.env.HSCROLL_EMAIL || 'e2e@example.com'
const PASSWORD = process.env.HSCROLL_PASSWORD || 'parola-e2e-123456'
const TABS = Number(process.env.HSCROLL_TABS || 12)   // 12 tab-uri depăşesc lăţimea şi la 1600 px
const VIEWS = [
  { name: 'desktop-1036', viewport: { width: 1036, height: 890 } },
  { name: 'wide-1600', viewport: { width: 1600, height: 900 } },
  { name: 'phone-390', ...devices['iPhone 13'], defaultBrowserType: undefined },   // Chromium cu profil de telefon
]
// Butoane pe care nu le apăsăm: distrug ceva, schimbă starea hostului (ar strica paşii următori ai
// auditului) sau scot pagina din aplicaţie. „Hide the host list" se ţine minte în localStorage şi ar
// ascunde sidebar-ul pentru tot restul vederii.
const SKIP = /log ?out|sign out|kill|close|delete|terminate|disconnect|restart|upgrade|reboot|shut|uninstall|reinstall|remove|revoke|end session|stop|detach|wake|power|forget|reset|clear|require 2fa|crown jewel|move to group|hide os updates|hide the host list|^kolokat|^hscroll-|^Home$/i
mkdirSync(OUT, { recursive: true })

const findings = new Map()
const add = (k, v) => { if (!findings.has(k)) findings.set(k, v) }

const measure = (page) => page.evaluate(() => {
  const out = { doc: null, escapees: [], scrolled: [], shiftable: [] }
  const de = document.documentElement
  if (de.scrollWidth > innerWidth + 1 || scrollX) out.doc = { sw: de.scrollWidth, vw: innerWidth, sx: scrollX }
  const desc = (el) => {
    const p = []
    for (let a = el, i = 0; a && i < 3; a = a.parentElement, i++) {
      p.push(a.tagName.toLowerCase() + (typeof a.className === 'string' && a.className ? '.' + a.className.trim().split(/\s+/).slice(0, 4).join('.') : ''))
    }
    return p.join(' < ')
  }
  for (const el of document.querySelectorAll('body *')) {
    const c = getComputedStyle(el)
    // absolut/fix fără strămoş poziţionat: se raportează la pagină şi ignoră `overflow` al părinţilor
    if ((c.position === 'absolute' || c.position === 'fixed') && (!el.offsetParent || el.offsetParent === document.body)) {
      const b = el.getBoundingClientRect()
      if (b.width && (b.right > innerWidth + 1 || b.left < -1)) out.escapees.push({ el: desc(el), right: Math.round(b.right), left: Math.round(b.left) })
    }
    const ox = c.overflowX
    if (ox === 'hidden' || ox === 'clip') {
      // un câmp de text îşi derulează singur conţinutul: normal, nu e o deplasare de layout
      if (el.scrollLeft && !/^(INPUT|TEXTAREA)$/.test(el.tagName)) out.scrolled.push({ el: desc(el), sl: el.scrollLeft })
      if (ox === 'hidden' && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 40) {
        const r = el.getBoundingClientRect()
        const f = [...el.querySelectorAll('button,a[href],input,textarea,select,[tabindex]:not([tabindex="-1"])')]
          .find((x) => { const b = x.getBoundingClientRect(); return b.width && b.right > r.right + 1 && getComputedStyle(x).visibility !== 'hidden' })
        if (f) out.shiftable.push({ el: desc(el), sw: el.scrollWidth, cw: el.clientWidth, focusable: desc(f) })
      }
    }
  }
  return out
})

async function record(view, step, page) {
  const m = await measure(page)
  if (m.doc) add(`${view}|doc|${step}`, { view, step, kind: 'page wider than the screen', ...m.doc })
  for (const e of m.escapees) add(`escape|${e.el}`, { view, step, kind: 'positioned element escapes every overflow', ...e })
  for (const e of m.scrolled) add(`scrolled|${e.el}`, { view, step, kind: 'clipping container was shifted', ...e })
  for (const e of m.shiftable) add(`shiftable|${e.el}`, { view, step, kind: 'overflow:hidden container with a focusable past its edge', ...e })
  // înapoi la zero, ca pasul următor să nu moştenească deplasarea
  await page.evaluate(() => {
    scrollTo(0, scrollY)
    for (const el of document.querySelectorAll('body *')) {
      const o = getComputedStyle(el).overflowX
      if ((o === 'hidden' || o === 'clip') && el.scrollLeft) el.scrollLeft = 0
    }
  })
}

async function poke(view, page, label) {
  const vw = page.viewportSize()
  for (const [x, y] of [[vw.width / 2, 60], [vw.width / 2, vw.height / 2], [vw.width - 30, vw.height - 30], [30, vw.height / 2]]) {
    await page.mouse.move(x, y)
    await page.mouse.wheel(600, 0)
  }
  await page.waitForTimeout(200)
  await record(view, label + ' +wheel', page)
  for (let i = 0; i < 30; i++) await page.keyboard.press('Tab')
  await page.waitForTimeout(150)
  await record(view, label + ' +tab-walk', page)
}

const api = (page, path, opts) => page.evaluate(async ({ path, opts }) => {
  const r = await fetch(path, { credentials: 'same-origin', ...opts })
  return { ok: r.ok, status: r.status, body: await r.json().catch(() => null) }
}, { path, opts })

const browser = await chromium.launch()
const coverage = []
let toolError = ''
const madeSids = []   // create de audit: le închidem la final
const tabSids = []    // deschise ca tab-uri: cele găsite vii + cele create
try {
  for (const v of VIEWS) {
    const { name, ...opts } = v
    const ctx = await browser.newContext(opts)
    const page = await ctx.newPage()
    page.setDefaultTimeout(5000)
    await page.addInitScript(() => {
      for (const k of ['wt_walkthrough_done', 'wt_tip_addhost_agent', 'wt_tip_addhost_ssh', 'wt_tip_terminal_paste', 'wt_tip_toolbar']) localStorage.setItem(k, '1')
    })
    await page.goto(BASE)
    await page.fill('input[type=email]', EMAIL)
    await page.fill('input[type=password]', PASSWORD)
    await page.click('button:has-text("Sign in")')
    await page.waitForSelector('[data-testid="dashboard"]', { timeout: 15000 })
    await poke(name, page, 'dashboard')

    // un host online; sesiunile le creăm o singură dată (prima vedere) şi le refolosim
    if (!tabSids.length) {
      const hosts = (await api(page, '/api/hosts')).body
      const host = (Array.isArray(hosts) ? hosts : hosts?.hosts || []).find((h) => h.online)
      if (!host) { toolError = 'no online host (run e2e first)'; break }
      // paşii de dinainte (e2e, a11y, fs, mobile) lasă sesiuni vii pe host, iar plafonul e 32: le
      // refolosim ca tab-uri şi creăm doar cât lipseşte, până la plafon. Le închidem doar pe ale noastre.
      const listed = (await api(page, '/api/sessions')).body
      const live = (Array.isArray(listed) ? listed : listed?.sessions || [])
        .filter((s) => s.host_id === host.id && ['live', 'creating'].includes(s.state)).map((s) => s.id)
      tabSids.push(...live.slice(0, TABS))
      while (tabSids.length < TABS) {
        const r = await api(page, `/api/hosts/${host.id}/sessions`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ title: `hscroll-long-session-name-${tabSids.length}` }) })
        if (!r.ok) break   // plafonul: mergem cu câte avem, dacă ajung
        madeSids.push(r.body.id)
        tabSids.push(r.body.id)
      }
      // sub 8 tab-uri banda nu mai depăşeşte lăţimea la 1600 px: auditul n-ar mai testa cazul
      if (tabSids.length < 8) { toolError = `only ${tabSids.length} sessions could be opened as tabs (need 8)`; break }
      await page.evaluate((h) => { location.hash = '#/h/' + h }, host.id)
      await page.waitForTimeout(1500)
      await poke(name, page, 'host page')
    }
    for (const s of tabSids) {
      await page.evaluate((s) => { location.hash = '#/s/' + s }, s)
      await page.waitForTimeout(300)
    }
    await page.waitForTimeout(1500)
    await poke(name, page, `session, ${tabSids.length} tabs`)

    const tag = (inner) => page.evaluate(({ inner, skip }) => {
      const S = new RegExp(skip, 'i')
      const roots = inner
        ? [...document.querySelectorAll('[role=dialog],[role=menu],[aria-modal=true],.wt-drawer,[role=tablist],[role=complementary]')]
        : [document.body]
      const out = []
      for (const r of roots) {
        for (const b of r.querySelectorAll('button,[role=tab],[role=menuitem]')) {
          if (!b.offsetParent || b.disabled || b.closest('.xterm')) continue
          const l = (b.getAttribute('aria-label') || b.getAttribute('title') || b.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 60)
          if (!l || S.test(l)) continue
          const id = (inner ? 'in' : 'top') + out.length
          b.setAttribute('data-hscroll', id)
          out.push([id, l])
        }
      }
      return out
    }, { inner, skip: SKIP.source })
    // stare curată între butoane: o reîncărcare reală (un goto doar cu alt `#` lasă dialogurile deschise)
    const fresh = async () => {
      await page.goto(`${BASE}/#/s/${tabSids.at(-1)}`)
      await page.evaluate(() => localStorage.setItem('wt-sidebar-collapsed', '0'))
      await page.reload()
      await page.waitForTimeout(1800)
    }
    const norm = (x) => x.replace(/[0-9]+/g, '#')   // „Alerts — unread: 6" rămâne acelaşi buton
    const seen = new Set()
    let tried = 0, inner = 0
    for (const [, l] of await tag(false)) {
      if (seen.has(norm(l))) continue
      seen.add(norm(l))
      try {
        const hit = (await tag(false)).find(([, x]) => norm(x) === norm(l))
        if (!hit) continue
        await page.locator(`[data-hscroll="${hit[0]}"]`).click({ timeout: 2000 })
        tried++
        await page.waitForTimeout(1200)
        await poke(name, page, 'opened: ' + l)
        for (const [iid, il] of (await tag(true)).filter(([, x]) => !seen.has(norm(x))).slice(0, 40)) {
          // un clic poate închide meniul sau schimba pasul dialogului: butoanele dispărute nu sunt erori
          if (!(await page.locator(`[data-hscroll="${iid}"]`).isVisible().catch(() => false))) continue
          await page.locator(`[data-hscroll="${iid}"]`).click({ timeout: 1500 }).catch(() => {})
          inner++
          await page.waitForTimeout(300)
          await record(name, `opened: ${l} → ${il}`, page)
          await page.mouse.move(200, 200)
          await page.mouse.wheel(600, 0)
          await page.waitForTimeout(150)
          await record(name, `opened: ${l} → ${il} +wheel`, page)
        }
      } catch { /* acoperit de altceva: se vede în acoperire */ }
      await fresh()
    }
    coverage.push({ name, tried, total: seen.size, inner })
    console.log(`${name}: ${tried}/${seen.size} buttons opened, ${inner} clicks inside panels`)
    await page.screenshot({ path: `${OUT}/hscroll-${name}.png` }).catch(() => {})
    await ctx.close()
  }
} catch (e) {
  toolError = String(e?.message || e).split('\n')[0]
} finally {
  // sesiunile create de noi se închid, altfel ating plafonul hostului pentru paşii de după
  if (madeSids.length) {
    const ctx = await browser.newContext()
    const page = await ctx.newPage()
    try {
      await page.goto(BASE)
      await page.fill('input[type=email]', EMAIL)
      await page.fill('input[type=password]', PASSWORD)
      await page.click('button:has-text("Sign in")')
      await page.waitForSelector('[data-testid="dashboard"]', { timeout: 15000 })
      for (const s of madeSids) await api(page, `/api/sessions/${s}`, { method: 'DELETE' })
    } catch { /* containerul de CI e de unică folosinţă */ }
    await ctx.close()
  }
  await browser.close()
}

writeFileSync(`${OUT}/hscroll-report.json`, JSON.stringify({ coverage, findings: [...findings.values()], toolError }, null, 2))
for (const f of findings.values()) console.log('FINDING ' + JSON.stringify(f))
// acoperire prea mică = unealta n-a ajuns la butoane (dialog blocat, sidebar ascuns): nu e „verde"
const thin = coverage.filter((c) => c.total && c.tried / c.total < 0.8).map((c) => `${c.name} ${c.tried}/${c.total}`)
if (!toolError && coverage.length < VIEWS.length) toolError = `only ${coverage.length}/${VIEWS.length} views ran`
if (!toolError && thin.length) toolError = `coverage below 80%: ${thin.join(', ')}`
if (toolError) console.log('TOOL ERROR: ' + toolError)
// pe GitHub Actions jurnalele cer autentificare, adnotările nu: motivul eşecului ajunge acolo
const gh = (m) => console.log('::error title=hscroll-audit::' + m.replace(/%/g, '%25').replace(/\r?\n/g, '%0A'))
if (toolError) gh('could not audit: ' + toolError)
if (findings.size) gh(`${findings.size} findings; first: ` + [...findings.values()].slice(0, 3).map((f) => `${f.view} | ${f.step} | ${f.kind} | ${f.el || ''}`).join(' ;; '))
console.log(`HSCROLL-SUMMARY findings=${findings.size} views=${coverage.length}/${VIEWS.length} coverage="${coverage.map((c) => `${c.name} ${c.tried}/${c.total}+${c.inner}`).join('; ')}"${toolError ? ' tool_error="' + toolError.replace(/"/g, "'") + '"' : ''}`)
process.exit(findings.size ? 1 : toolError ? 2 : 0)

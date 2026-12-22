/* Lansarea semnată („Open terminal" din Kolokat, docs/design/SIGNED-LAUNCH.md) şi linkul simplu
   `#/x/<external_id>`. Logică pură, testată în launch.test.ts; App.tsx doar o leagă de UI.

   Aserţiunea vine în FRAGMENT (`/launch#a=<JWS>`): fragmentul nu ajunge în jurnalele de acces şi nici
   în `Referer`. O citim o singură dată, la pornire, şi o scoatem imediat din bara de adrese
   (`captureLaunch`, apelat din main.tsx înaintea primului render), apoi App o trimite prin POST. */

export const LAUNCH_PATH = '/launch'
/** sessionStorage: hostul de deschis după autentificare (supravieţuieşte paginii de login) */
export const OPEN_TARGET_KEY = 'wt_open_host'

const JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/
// acelaşi alfabet ca `hostmodel.norm_external_id` pe server (1-128 caractere)
const EXT_RE = /^[A-Za-z0-9._:@/-]{1,128}$/

/** Aserţiunea din `/launch#a=<JWS>`, sau null pe orice altă adresă. */
export function launchAssertion(pathname: string, hash: string): string | null {
  if (pathname.replace(/\/+$/, '') !== LAUNCH_PATH) return null
  const m = hash.match(/^#a=(.+)$/)
  if (!m || m[1].length > 4096 || !JWS_RE.test(m[1])) return null
  return m[1]
}

/** `#/x/<external_id>` → id-ul extern (decodat), sau null. */
export function externalIdFromHash(hash: string): string | null {
  const m = hash.match(/^#\/x\/(.+)$/)
  if (!m) return null
  let ext = m[1]
  try { ext = decodeURIComponent(ext) } catch { return null }
  return EXT_RE.test(ext) ? ext : null
}

export type OpenTarget = { kind: 'id'; id: number } | { kind: 'ext'; ext: string } | { kind: 'denied' }

/** `next` din răspunsul serverului (`#/new/<id>`) → ţinta; `host_denied` → mesajul „n-ai acces". */
export function targetFromNext(next: unknown, hostDenied: unknown): OpenTarget | null {
  if (hostDenied) return { kind: 'denied' }
  const m = typeof next === 'string' ? next.match(/^#\/new\/(\d{1,12})$/) : null
  return m ? { kind: 'id', id: Number(m[1]) } : null
}

function validTarget(v: unknown): OpenTarget | null {
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  if (o.kind === 'id' && typeof o.id === 'number' && Number.isInteger(o.id) && o.id > 0) return { kind: 'id', id: o.id }
  if (o.kind === 'ext' && typeof o.ext === 'string' && EXT_RE.test(o.ext)) return { kind: 'ext', ext: o.ext }
  if (o.kind === 'denied') return { kind: 'denied' }
  return null
}

export function rememberOpenTarget(target: OpenTarget | null): void {
  try {
    if (target) sessionStorage.setItem(OPEN_TARGET_KEY, JSON.stringify(target))
    else sessionStorage.removeItem(OPEN_TARGET_KEY)
  } catch { /* sessionStorage indisponibil: doar comoditatea se pierde */ }
}

/** Ţinta reţinută, o singură dată (o citire o şterge). */
export function takeOpenTarget(): OpenTarget | null {
  try {
    const raw = sessionStorage.getItem(OPEN_TARGET_KEY)
    sessionStorage.removeItem(OPEN_TARGET_KEY)
    return raw ? validTarget(JSON.parse(raw)) : null
  } catch {
    return null
  }
}

export type LaunchOutcome =
  | { kind: 'done'; target: OpenTarget | null; linked: boolean }
  /** sesiune nouă: ecranul „Eşti autentificat ca <cont> prin <emitent>" (L1) — cu factor (D3) sau Continuă */
  | { kind: 'factor'; ticket: string; totp: boolean; passkey: boolean; account: string; issuer: string }
  | { kind: 'confirm'; ticket: string; account: string; issuer: string }
  | { kind: 'invalid' }

/** Răspunsul JSON al lui POST /api/launch sau /api/launch/verify → ce face UI-ul. Orice formă
    necunoscută = invalid (fail closed: pagina normală de login). */
export function interpretLaunch(r: unknown): LaunchOutcome {
  if (!r || typeof r !== 'object') return { kind: 'invalid' }
  const o = r as Record<string, unknown>
  const ticket = typeof o.ticket === 'string' ? o.ticket : ''
  const account = typeof o.account === 'string' ? o.account : ''
  const issuer = typeof o.issuer === 'string' ? o.issuer : ''
  if (o.ok === true) return { kind: 'done', target: targetFromNext(o.next, o.host_denied), linked: o.linked === true }
  // fără contul afişat nu există ecran de confirmare: fail closed
  if (!ticket || !account) return { kind: 'invalid' }
  if (o.second_factor && typeof o.second_factor === 'object') {
    const f = o.second_factor as Record<string, unknown>
    return { kind: 'factor', ticket, totp: f.totp === true, passkey: f.passkey === true, account, issuer }
  }
  if (o.confirm === true) return { kind: 'confirm', ticket, account, issuer }
  return { kind: 'invalid' }
}

// Aserţiunea capturată la pornire (modul, nu stare React: main.tsx o ia înaintea primului render).
let captured: string | null = null
// Cât timp POST-ul lansării e în zbor, App nu cere /api/state: un răspuns „neautentificat" trimis
// înaintea cookie-ului ar putea sosi DUPĂ cel autentificat şi l-ar suprascrie.
let pending = false
export function launchPending(): boolean { return pending }
export function launchSettled(): void { pending = false }

/** Apelat din main.tsx: citeşte `/launch#a=…`, şterge imediat fragmentul şi calea din bara de
    adrese (istoric, Back, bookmark) şi întoarce true dacă a găsit o aserţiune. Hostul NU se citeşte
    din aserţiune (nesemnată aici): ţinta vine doar din răspunsul serverului, după verificare (L3). */
export function captureLaunch(loc: { pathname: string; hash: string } = window.location): boolean {
  const a = launchAssertion(loc.pathname, loc.hash)
  // pe /launch, cu sau fără aserţiune validă: fragmentul nu rămâne în bara de adrese
  if (loc.pathname.replace(/\/+$/, '') === LAUNCH_PATH) {
    try { window.history.replaceState(null, '', '/') } catch { /* */ }
  }
  if (!a) return false
  captured = a
  pending = true
  return true
}

/** Aserţiunea capturată, o singură dată. */
export function takeCapturedLaunch(): string | null {
  const a = captured
  captured = null
  return a
}

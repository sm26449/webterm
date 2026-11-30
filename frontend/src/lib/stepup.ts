/* Ce îi cerem omului la un step-up pe un host (3.5.13).

   Serverul refuză cu un cod stabil (`stepup.passkey` / `stepup.totp` / `stepup.password` /
   `stepup.needsFactor` / `host.needs2faSso`), iar `/api/state` spune dinainte ce factor are
   contul (`stepup_method`). Codul refuzului câştigă (e răspunsul serverului la O cerere
   anume — inclusiv re-auth-ul cu parola pe o ţintă FĂRĂ 2FA la deploy de cheie); fără cod
   (prompt proactiv, înainte de cerere) decidem din metoda contului.

   De ce contează: parola singură NU mai deschide un host 2FA. Un cont fără passkey şi fără
   TOTP primeşte `needsFactor` — UI-ul nu-i mai cere o parolă care oricum ar fi refuzată, ci
   îl trimite la Setări → Autentificare & 2FA. Iar un cont cu TOTP pe un deploy cu WebAuthn
   primeşte direct promptul TOTP, nu o ceremonie passkey sortită eşecului. */

export type StepupMethod = 'passkey' | 'sso' | 'totp' | 'none'
export type StepupPrompt = 'passkey' | 'totp' | 'password' | 'sso' | 'needsFactor'

export function stepupPrompt(
  code: string | undefined | null,
  method: StepupMethod | null | undefined,
  webauthn: boolean,
): StepupPrompt {
  switch (code) {
    case 'stepup.needsFactor': return 'needsFactor'
    case 'stepup.totp': return 'totp'
    case 'stepup.password': return 'password'
    case 'stepup.passkey': return webauthn ? 'passkey' : 'password'
    case 'host.needs2faSso': return 'sso'
  }
  switch (method) {
    case 'passkey': return webauthn ? 'passkey' : 'password'
    case 'totp': return 'totp'
    case 'sso': return 'sso'
    case 'none': return 'needsFactor'
  }
  // gateway mai vechi (fără `stepup_method`): comportamentul de dinainte
  return webauthn ? 'passkey' : 'password'
}

/** Eticheta butonului de deblocare de pe terminalul blocat (3.5.15). Spunea mereu „Deblochează
    cu passkey", inclusiv pentru conturile cu cod de autentificare, SSO sau fără niciun factor —
    adică exact omul care n-avea passkey citea că i se cere unul. Aceeaşi decizie ca promptul
    (`stepupPrompt`): codul ultimului refuz câştigă, altfel metoda contului. */
export function unlockLabelKey(kind: StepupPrompt): string {
  switch (kind) {
    case 'passkey': return 'session.unlockWithPasskey'
    case 'totp': return 'session.unlockWithTotp'
    case 'sso': return 'session.unlockWithSso'
    case 'needsFactor': return 'session.unlockNeedsFactor'
    default: return 'session.unlock'
  }
}

/** Mesajul `locked` de pe WS-ul terminalului poartă (opţional) motivul. `stepup_max` = plafonul
    absolut de 60 min de la factorul care a autorizat terminalul pe un host 2FA. */
export function lockTextKeys(reason: string | undefined | null): { title: string; desc: string } {
  if (reason === 'stepup_max') return { title: 'session.lockedTitleMax', desc: 'session.lockedDescMax' }
  // 3.9.1: blocat fiindcă un admin tocmai a pornit „Require 2FA" pe host (core.lock_host_for_2fa)
  if (reason === '2fa_enabled') return { title: 'session.lockedTitle2faOn', desc: 'session.lockedDesc2faOn' }
  return { title: 'session.lockedTitle', desc: 'session.lockedDesc' }
}

/** Redirect de pagină întreagă la IdP pentru un step-up SSO (acelaşi ca în api() la
    `host.needs2faSso`); întoarcerea restaurează hash-ul curent. */
export function ssoStepupRedirect(hostId: number): void {
  try {
    sessionStorage.setItem('wt_stepup_return', window.location.hash)
    // un step-up de HOST nu redeschide Setările: ţinta lăsată de o schimbare de acces abandonată
    // (lib/api.ts withAccessReauth, cheia `wt_settings_return`) ar fi consumată la întoarcere (RB-03 review)
    if (hostId !== 0) sessionStorage.removeItem('wt_settings_return')
  } catch { /* */ }
  window.location.href = '/api/oidc/login?intent=stepup&host_id=' + hostId
}

/** The credential a step-up ceremony produces, named EXACTLY as the HTTP routes read it
    (`SessionIn.stepup_grant` / `stepup_password` / `stepup_totp`). It used to carry the code as
    `totp`, which every HTTP route ignored — so an account with only an authenticator app could
    not step up from the web on a 2FA host (security review of 3.6.7, F5.1). */
export type StepupCred = { stepup_grant?: string; stepup_password?: string; stepup_totp?: string }

export function totpCred(code: string): StepupCred {
  return { stepup_totp: code.trim() }
}

/** POST /api/hosts/{id}/stepup answers `{ok, opened, window}` (3.6.7): `opened` = this call
    opened the window, `window` = seconds left on it (0 = none). A no-op (no factor in the body,
    host without 2FA) is `{ok: true, opened: false, window: 0}` — not a success to retry on. */
export type StepupResult = { ok?: boolean; opened?: boolean; window?: number }

export function stepupSucceeded(r: StepupResult | null | undefined): boolean {
  if (!r) return false
  if (r.opened === undefined) return r.ok !== false          // an older gateway: ok was the signal
  return r.opened || (r.window ?? 0) > 0
}

/** The terminal's WebSocket unlock message keeps its own field names (`grant`/`password`/`totp`). */
export function wsUnlockMessage(cred: StepupCred): { type: 'unlock'; grant: string; password: string; totp: string } {
  return { type: 'unlock', grant: cred.stepup_grant ?? '', password: cred.stepup_password ?? '',
    totp: cred.stepup_totp ?? '' }
}

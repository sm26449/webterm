// Preavizul de idle-lock (3.13.1): termenul de blocare PER TERMINAL, nu un ceas global.
//
// De ce: până în 3.13.0 bannerul „se blochează în 60 s" număra după un ceas local al ferestrei
// (orice tastă / click, în orice tab), dar serverul blochează fiecare sesiune 2FA după INPUT-ul
// ei. Tastai într-un terminal fără 2FA → bannerul tăcea, iar cel cu 2FA se bloca oricum; un
// terminal deja blocat continua să declanşeze bannerul la fiecare pauză, la nesfârşit. Acum
// fiecare SessionView 2FA montat şi deblocat îşi anunţă termenul (din `lock_at.lock_in` al
// serverului, apoi împins la fiecare octet trimis), iar App ia cel mai apropiat. Blocat,
// demontat sau fără idle-lock → scos din listă.

export const IDLE_DEADLINE_EVENT = 'wt-idle-deadline'
/** fereastra preavizului: bannerul apare cu atâtea secunde înainte de blocare */
export const IDLE_WARN_SECS = 60
/** Un termen trecut de atât fără `locked` e învechit (review 3.13.1, M3): serverul n-a blocat, deci
    cineva a tastat în acel terminal din altă fereastră / alt dispozitiv. Nu-l lăsăm să ascundă
    termenul real al altui terminal. (Sweep-ul serverului rulează la 15 s: marja îl acoperă cu tot cu reţeaua.) */
export const IDLE_STALE_MS = 30_000

export interface IdleDeadlineDetail {
  sid: string
  /** momentul blocării pe ceasul browserului (ms), sau null = nu mai contează (blocat, plecat) */
  at: number | null
}

export function publishIdleDeadline(sid: string, at: number | null): void {
  window.dispatchEvent(new CustomEvent<IdleDeadlineDetail>(IDLE_DEADLINE_EVENT, { detail: { sid, at } }))
}

/** `lock_in` (secunde, calculat de server) → termen local; orice altceva → null */
export function deadlineFromLockIn(lockIn: unknown, now: number): number | null {
  return typeof lockIn === 'number' && Number.isFinite(lockIn) && lockIn >= 0 ? now + lockIn * 1000 : null
}

/** Secundele până la cea mai apropiată blocare, sau null când nu e niciun termen. */
export function nearestRemaining(deadlines: ReadonlyMap<string, number>, now: number): number | null {
  let min: number | null = null
  for (const at of deadlines.values()) {
    if (at < now - IDLE_STALE_MS) continue
    if (min === null || at < min) min = at
  }
  return min === null ? null : Math.ceil((min - now) / 1000)
}

/** Ce arată bannerul: secundele rămase în fereastra de preaviz, altfel null (inclusiv după termen). */
export function warnSeconds(remaining: number | null): number | null {
  return remaining !== null && remaining > 0 && remaining <= IDLE_WARN_SECS ? remaining : null
}

/* Ce schimbare de programare a backup-ului SCADE protecţia (3.9.1) — oglinda lui
   `backup_api._schedule_reduced`. Serverul decide (cere re-auth-ul contului); clientul o
   foloseşte doar ca să ceară parola / passkey-ul DOAR când chiar e nevoie: pornirea sau
   îndesirea backup-ului rămân un singur clic. O valoare veche necunoscută = cea mai sigură
   (orice schimbare e o reducere), ca pe server. */
export type Schedule = 'off' | 'daily' | 'weekly'

const RANK: Record<string, number> = { off: 0, weekly: 1, daily: 2 }

export function scheduleReduces(oldSched: string | undefined, oldTx: boolean,
                                newSched: Schedule, newTx: boolean): boolean {
  const before = oldSched !== undefined && oldSched in RANK ? RANK[oldSched] : 2
  return RANK[newSched] < before || (oldTx && !newTx)
}

/** Varianta „citeşte întâi" a comenzii de instalare afişate.

    Serverul dă `curl … <url> | sh` sau `curl … <url> | sudo sh [-s -- opţiuni]`; de aici scoatem
    două comenzi: descărcarea într-un fişier şi rularea lui. Tokenul de enrolare se consumă la
    descărcare, dar scriptul conţine tokenul PERMANENT al agentului, deci fişierul rămâne valid
    până la o reinstalare. Tocmai de aceea `umask 077` (nu e citibil de alţi useri) şi `cd ~`: într-un
    dosar în care scrie oricine (/tmp) fişierul ar putea fi înlocuit până îl rulezi ca root. */
export function readFirstCommands(cmd: string): { download: string; run: string } | null {
  const m = /^(curl\s.+?)\s\|\s(sudo\s)?sh(?:\s-s\s--((?:\s--?[a-z][a-z-]*)+))?$/.exec(cmd.trim())
  if (!m) return null
  return {
    download: `cd ~ && (umask 077; ${m[1]} -o evershell-install.sh)`,
    run: `${m[2] ?? ''}sh evershell-install.sh${m[3] ?? ''}`,
  }
}

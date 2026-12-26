import type { ITheme } from '@xterm/xterm'
import { lsGet, lsRemove, lsSet } from './storage'
import { themePref } from './theme'
import type { ThemeFamily } from './themeModel'

/** Terminal color schemes. The 16 ANSI colors are what an operator actually sees
   99% of the time (errors, `git diff`, `ls`, vim, prompts) — xterm's built-in
   defaults are not calibrated for a near-black background, so we ship a proper
   palette. Selectable independently of the UI theme, persisted in localStorage. */
export type TermSchemeId =
  | 'evershell-dark' | 'webterm-dark' | 'gruvbox-dark' | 'catppuccin-mocha'
  | 'macos-terminal' | 'campbell' | 'tango-dark' | 'breeze-konsole'

/* `nameKey`: numele afişat e tradus (schemele mărcii); celelalte au nume proprii, aceleaşi în orice
   limbă. Afişarea trece prin schemeName(). */
export const TERM_SCHEMES: { id: TermSchemeId; name: string; nameKey?: string; theme: ITheme }[] = [
  {
    // 3.7.1: schema mărcii (docs/brand/cursor): fundal Petrol, text Cream, cursorul Phosphor. ANSI
    // calibrat pe petrol (#0d3640 e mai deschis decât negrul Classic): fiecare culoare ≥ 4,5:1 pe
    // fundal, brightBlack (comentarii / text estompat) ≥ 3:1 — verificat în termtheme.test.ts.
    id: 'evershell-dark',
    name: 'EverShell',
    nameKey: 'theme.scheme.evershell',
    theme: {
      background: '#0d3640', foreground: '#f6f4ee',
      cursor: '#f2a33a', cursorAccent: '#0d3640',
      selectionBackground: '#25616f', selectionForeground: '#ffffff',
      black: '#072229', red: '#ff8a80', green: '#8fd9a0', yellow: '#f5c35b',
      blue: '#7cbcff', magenta: '#e8a2ea', cyan: '#6fdada', white: '#d5dedd',
      brightBlack: '#7d9ba1', brightRed: '#ffaaa2', brightGreen: '#b0ebbc', brightYellow: '#ffd98a',
      brightBlue: '#a6d2ff', brightMagenta: '#f2c0f3', brightCyan: '#97ecec', brightWhite: '#ffffff',
    },
  },
  {
    id: 'webterm-dark',
    // 3.7.0 → „EverShell Dark"; 3.7.1 → „Classic Dark" (familia istorică a devenit Classic). Doar numele
    // afişat: id-ul (salvat în preferinţe şi în schema per-host) rămâne webterm-dark.
    name: 'Classic Dark',
    nameKey: 'theme.scheme.classicDark',
    theme: {
      background: '#0b0e14', foreground: '#d6dee8',
      cursor: '#7dd3fc', cursorAccent: '#0b0e14',
      selectionBackground: '#2c3b57', selectionForeground: '#e6ebf1',
      black: '#3b4048', red: '#e06c75', green: '#98c379', yellow: '#e5c07b',
      blue: '#61afef', magenta: '#c678dd', cyan: '#56b6c2', white: '#abb2bf',
      brightBlack: '#5c6370', brightRed: '#ef8a94', brightGreen: '#b5e08f', brightYellow: '#f0d399',
      brightBlue: '#7ec5ff', brightMagenta: '#d99ae8', brightCyan: '#6fd0dd', brightWhite: '#e6ebf1',
    },
  },
  {
    id: 'gruvbox-dark',
    name: 'Gruvbox Dark',
    theme: {
      background: '#1d2021', foreground: '#ebdbb2',
      cursor: '#ebdbb2', cursorAccent: '#1d2021',
      selectionBackground: '#504945', selectionForeground: '#ebdbb2',
      black: '#282828', red: '#cc241d', green: '#98971a', yellow: '#d79921',
      blue: '#458588', magenta: '#b16286', cyan: '#689d6a', white: '#a89984',
      brightBlack: '#928374', brightRed: '#fb4934', brightGreen: '#b8bb26', brightYellow: '#fabd2f',
      brightBlue: '#83a598', brightMagenta: '#d3869b', brightCyan: '#8ec07c', brightWhite: '#ebdbb2',
    },
  },
  {
    id: 'catppuccin-mocha',
    name: 'Catppuccin Mocha',
    theme: {
      background: '#1e1e2e', foreground: '#cdd6f4',
      cursor: '#f5e0dc', cursorAccent: '#1e1e2e',
      selectionBackground: '#585b70', selectionForeground: '#cdd6f4',
      black: '#45475a', red: '#f38ba8', green: '#a6e3a1', yellow: '#f9e2af',
      blue: '#89b4fa', magenta: '#f5c2e7', cyan: '#94e2d5', white: '#bac2de',
      brightBlack: '#585b70', brightRed: '#f38ba8', brightGreen: '#a6e3a1', brightYellow: '#f9e2af',
      brightBlue: '#89b4fa', brightMagenta: '#f5c2e7', brightCyan: '#94e2d5', brightWhite: '#a6adc8',
    },
  },
  // ── 3.6.4: paletele familiilor de temă (schema implicită când alegi familia, vezi FAMILY_SCHEME).
  // Culorile ANSI sunt cele publice ale fiecărui terminal; fundalul rămâne închis, ca toată zona
  // de terminal (DESIGN-SYSTEM.md → Themes). Numele descriu stilul, nu sunt mărci.
  {
    // Terminal.app (culorile ANSI ale profilului implicit), pe fundalul închis al modului dark
    id: 'macos-terminal',
    name: 'macOS Terminal style',
    theme: {
      background: '#1e1e1e', foreground: '#e5e5e5',
      cursor: '#a5a5a5', cursorAccent: '#1e1e1e',
      selectionBackground: '#3f638b', selectionForeground: '#ffffff',
      black: '#000000', red: '#c23621', green: '#25bc24', yellow: '#adad27',
      blue: '#492ee1', magenta: '#d338d3', cyan: '#33bbc8', white: '#cbcccd',
      brightBlack: '#818383', brightRed: '#fc391f', brightGreen: '#31e722', brightYellow: '#eaec23',
      brightBlue: '#5833ff', brightMagenta: '#f935f8', brightCyan: '#14f0f0', brightWhite: '#e9ebeb',
    },
  },
  {
    // Windows Terminal — „Campbell", schema implicită
    id: 'campbell',
    name: 'Campbell',
    theme: {
      background: '#0c0c0c', foreground: '#cccccc',
      cursor: '#ffffff', cursorAccent: '#0c0c0c',
      selectionBackground: '#3a3a3a', selectionForeground: '#ffffff',
      black: '#0c0c0c', red: '#c50f1f', green: '#13a10e', yellow: '#c19c00',
      blue: '#0037da', magenta: '#881798', cyan: '#3a96dd', white: '#cccccc',
      brightBlack: '#767676', brightRed: '#e74856', brightGreen: '#16c60c', brightYellow: '#f9f1a5',
      brightBlue: '#3b78ff', brightMagenta: '#b4009e', brightCyan: '#61d6d6', brightWhite: '#f2f2f2',
    },
  },
  {
    // paleta Tango (GNOME Terminal), pe fundalul închis libadwaita
    id: 'tango-dark',
    name: 'Tango',
    theme: {
      background: '#1d1d20', foreground: '#deddda',
      cursor: '#deddda', cursorAccent: '#1d1d20',
      selectionBackground: '#3d4d66', selectionForeground: '#ffffff',
      black: '#2e3436', red: '#cc0000', green: '#4e9a06', yellow: '#c4a000',
      blue: '#3465a4', magenta: '#75507b', cyan: '#06989a', white: '#d3d7cf',
      brightBlack: '#555753', brightRed: '#ef2929', brightGreen: '#8ae234', brightYellow: '#fce94f',
      brightBlue: '#729fcf', brightMagenta: '#ad7fa8', brightCyan: '#34e2e2', brightWhite: '#eeeeec',
    },
  },
  {
    // 3.6.11: schema „Breeze" a Konsole (KDE Plasma), pe fundalul ei #232627
    id: 'breeze-konsole',
    name: 'Breeze (Konsole style)',
    theme: {
      background: '#232627', foreground: '#fcfcfc',
      cursor: '#fcfcfc', cursorAccent: '#232627',
      selectionBackground: '#2980b9', selectionForeground: '#ffffff',
      black: '#232627', red: '#ed1515', green: '#11d116', yellow: '#f67400',
      blue: '#1d99f3', magenta: '#9b59b6', cyan: '#1abc9c', white: '#fcfcfc',
      brightBlack: '#7f8c8d', brightRed: '#c0392b', brightGreen: '#1cdc9a', brightYellow: '#fdbc4b',
      brightBlue: '#3daee9', brightMagenta: '#8e44ad', brightCyan: '#16a085', brightWhite: '#ffffff',
    },
  },
]

/** Schema implicită a fiecărei familii de temă: fără o alegere explicită (`wt_term_scheme` lipsă),
    terminalul urmează familia. Classic (`webterm`) → `webterm-dark`, deci cine a rămas pe Classic vede
    exact ce vedea înainte de 3.6.4; EverShell (3.7.1) → schema mărcii. */
export const FAMILY_SCHEME: Record<ThemeFamily, TermSchemeId> = {
  evershell: 'evershell-dark',
  webterm: 'webterm-dark',
  mac: 'macos-terminal',
  win: 'campbell',
  gnome: 'tango-dark',
  kde: 'breeze-konsole',
}

// ── schemă proprie (editabilă din Setări / importată din iTerm2 sau VS Code) ──

const CUSTOM_KEY = 'wt_term_custom'

/** Cheile de culoare pe care le edităm/importăm (ordinea = ordinea din editor). */
export const COLOR_KEYS = [
  'background', 'foreground', 'cursor', 'selectionBackground',
  'black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white',
  'brightBlack', 'brightRed', 'brightGreen', 'brightYellow',
  'brightBlue', 'brightMagenta', 'brightCyan', 'brightWhite',
] as const
export type ColorKey = (typeof COLOR_KEYS)[number]


/* Numele schemei importate. Era hardcodat „Schema mea" — românesc, într-un build englez,
   la doi paşi de cheile `settings.customScheme`. Modulul nu are acces la hook-ul de i18n
   (nu e componentă), deci exportăm identificatorul şi îl traduce cine îl afişează. */
export const CUSTOM_SCHEME_NAME = 'custom'

export function customTheme(): ITheme | null {
  try {
    const raw = lsGet(CUSTOM_KEY)
    if (!raw) return null
    const t = JSON.parse(raw) as ITheme
    return t && typeof t === 'object' && t.background ? t : null
  } catch {
    return null
  }
}

export function saveCustomTheme(theme: ITheme): void {
  lsSet(CUSTOM_KEY, JSON.stringify(theme))
  // cursorAccent lipsă ar lăsa cursorul invizibil pe fundaluri deschise
  window.dispatchEvent(new Event('wt-termscheme'))
}

export function clearCustomTheme(): void {
  lsRemove(CUSTOM_KEY)
  window.dispatchEvent(new Event('wt-termscheme'))
}

/** Numele afişat al unei scheme: tradus pentru schemele mărcii, „custom" → cheia ei, altfel numele propriu. */
export function schemeName(s: { id: string; name: string; nameKey?: string }, t: (key: string) => string): string {
  if (s.id === 'custom') return t('settings.customSchemeName')
  return s.nameKey ? t(s.nameKey) : s.name
}

/** Schemele disponibile, inclusiv cea proprie (dacă există). */
export function allSchemes(): { id: string; name: string; nameKey?: string; theme: ITheme }[] {
  const custom = customTheme()
  return custom
    ? [...TERM_SCHEMES, { id: 'custom', name: CUSTOM_SCHEME_NAME, theme: custom }]
    : TERM_SCHEMES
}

/** Schema aleasă EXPLICIT (null = urmează familia temei). */
export function explicitTermScheme(): string | null {
  const v = lsGet('wt_term_scheme')
  return v && allSchemes().some((s) => s.id === v) ? v : null
}

export function currentTermScheme(): string {
  return explicitTermScheme() ?? FAMILY_SCHEME[themePref().family] ?? FAMILY_SCHEME.webterm
}

export function setTermScheme(id: string): void {
  lsSet('wt_term_scheme', id)
  window.dispatchEvent(new Event('wt-termscheme'))
}

/** „Potrivit cu tema": şterge alegerea explicită → schema familiei temei. */
export function followThemeTermScheme(): void {
  lsRemove('wt_term_scheme')
  window.dispatchEvent(new Event('wt-termscheme'))
}

/** Schema unei sesiuni: override per-host (ex. „prod = roșiatic"), altfel cea globală. */
export function termTheme(id: string = currentTermScheme()): ITheme {
  // id necunoscut (schemă proprie ştearsă, id vechi) → schema familiei temei, nu prima din listă
  const all = allSchemes()
  return (all.find((s) => s.id === id) ?? all.find((s) => s.id === FAMILY_SCHEME[themePref().family]) ?? TERM_SCHEMES[0]).theme
}

export function hostScheme(hostId: number | undefined): string {
  if (hostId == null) return currentTermScheme()
  try {
    const map = JSON.parse(lsGet('wt_host_schemes') || '{}')
    const id = map[String(hostId)]
    return id && allSchemes().some((s) => s.id === id) ? id : currentTermScheme()
  } catch {
    return currentTermScheme()
  }
}

/** Schema setată EXPLICIT pe host (null = urmează globala) — pentru UI-ul de selecție. */
export function hostSchemeRaw(hostId: number): string | null {
  try {
    const map = JSON.parse(lsGet('wt_host_schemes') || '{}')
    return map[String(hostId)] ?? null
  } catch {
    return null
  }
}

export function setHostScheme(hostId: number, id: string | null): void {
  let map: Record<string, string> = {}
  try { map = JSON.parse(lsGet('wt_host_schemes') || '{}') } catch { /* reset */ }
  if (id) map[String(hostId)] = id
  else delete map[String(hostId)]
  lsSet('wt_host_schemes', JSON.stringify(map))
  window.dispatchEvent(new Event('wt-termscheme'))
}

// ── import: iTerm2 (.itermcolors, plist XML) și VS Code (JSON cu terminal.ansi*) ──

const ITERM_MAP: Record<string, ColorKey> = {
  'Background Color': 'background', 'Foreground Color': 'foreground',
  'Cursor Color': 'cursor', 'Selection Color': 'selectionBackground',
  'Ansi 0 Color': 'black', 'Ansi 1 Color': 'red', 'Ansi 2 Color': 'green',
  'Ansi 3 Color': 'yellow', 'Ansi 4 Color': 'blue', 'Ansi 5 Color': 'magenta',
  'Ansi 6 Color': 'cyan', 'Ansi 7 Color': 'white',
  'Ansi 8 Color': 'brightBlack', 'Ansi 9 Color': 'brightRed',
  'Ansi 10 Color': 'brightGreen', 'Ansi 11 Color': 'brightYellow',
  'Ansi 12 Color': 'brightBlue', 'Ansi 13 Color': 'brightMagenta',
  'Ansi 14 Color': 'brightCyan', 'Ansi 15 Color': 'brightWhite',
}

const VSCODE_MAP: Record<string, ColorKey> = {
  'terminal.background': 'background', 'terminal.foreground': 'foreground',
  'terminalCursor.foreground': 'cursor', 'terminal.selectionBackground': 'selectionBackground',
  'terminal.ansiBlack': 'black', 'terminal.ansiRed': 'red', 'terminal.ansiGreen': 'green',
  'terminal.ansiYellow': 'yellow', 'terminal.ansiBlue': 'blue', 'terminal.ansiMagenta': 'magenta',
  'terminal.ansiCyan': 'cyan', 'terminal.ansiWhite': 'white',
  'terminal.ansiBrightBlack': 'brightBlack', 'terminal.ansiBrightRed': 'brightRed',
  'terminal.ansiBrightGreen': 'brightGreen', 'terminal.ansiBrightYellow': 'brightYellow',
  'terminal.ansiBrightBlue': 'brightBlue', 'terminal.ansiBrightMagenta': 'brightMagenta',
  'terminal.ansiBrightCyan': 'brightCyan', 'terminal.ansiBrightWhite': 'brightWhite',
}

const hex2 = (v: number) => Math.max(0, Math.min(255, Math.round(v * 255))).toString(16).padStart(2, '0')

/** Eroare de import cu cheie i18n: lib-ul rămâne pur (fără `t`), iar UI-ul traduce cheia;
    `message` rămâne în engleză pentru consolă / teste. */
export class ThemeFileError extends Error {
  key: string
  vars: Record<string, string | number>
  constructor(key: string, message: string, vars: Record<string, string | number> = {}) {
    super(message)
    this.name = 'ThemeFileError'
    this.key = key
    this.vars = vars
  }
}

/** Parsează un fișier de temă (iTerm2 sau VS Code) → ITheme parțial.
    Aruncă ThemeFileError (cheie i18n) dacă nu recunoaște formatul. */
export function parseThemeFile(name: string, text: string): ITheme {
  const out: Record<string, string> = {}

  if (name.toLowerCase().endsWith('.itermcolors') || text.includes('<plist')) {
    const doc = new DOMParser().parseFromString(text, 'application/xml')
    if (doc.querySelector('parsererror')) throw new ThemeFileError('settings.themeImport.brokenXml', 'invalid .itermcolors file (broken XML)')
    const dict = doc.querySelector('plist > dict')
    if (!dict) throw new ThemeFileError('settings.themeImport.missingDict', 'invalid .itermcolors file (missing dict)')
    const kids = [...dict.children]
    for (let i = 0; i < kids.length - 1; i++) {
      if (kids[i].tagName !== 'key') continue
      const target = ITERM_MAP[kids[i].textContent?.trim() ?? '']
      const val = kids[i + 1]
      if (!target || val.tagName !== 'dict') continue
      const comp: Record<string, number> = {}
      const sub = [...val.children]
      for (let j = 0; j < sub.length - 1; j++) {
        if (sub[j].tagName === 'key') comp[sub[j].textContent!.trim()] = Number(sub[j + 1].textContent)
      }
      const r = comp['Red Component'], g = comp['Green Component'], b = comp['Blue Component']
      if ([r, g, b].every((x) => typeof x === 'number' && !Number.isNaN(x))) {
        out[target] = `#${hex2(r)}${hex2(g)}${hex2(b)}`
      }
    }
  } else {
    // VS Code: fie tema completă ({"colors": {...}}), fie doar obiectul de culori.
    // Temele VS Code au adesea comentarii // și virgule finale — le tolerăm.
    const cleaned = text.replace(/\/\/.*$/gm, '').replace(/,\s*([}\]])/g, '$1')
    let json: Record<string, unknown>
    try {
      json = JSON.parse(cleaned)
    } catch {
      throw new ThemeFileError('settings.themeImport.unknownFormat', 'unrecognised format — expected .itermcolors or a VS Code theme (JSON)')
    }
    const colors = (json.colors ?? json) as Record<string, string>
    for (const [k, target] of Object.entries(VSCODE_MAP)) {
      const v = colors[k]
      if (typeof v === 'string' && /^#[0-9a-f]{6,8}$/i.test(v)) out[target] = v.slice(0, 7)
    }
  }

  const got = Object.keys(out).length
  if (got < 8) throw new ThemeFileError('settings.themeImport.tooFewColours', `only found ${got} colours — this does not look like a terminal theme`, { count: got })
  // completăm ce lipsește din schema implicită, ca terminalul să fie mereu valid
  const base = TERM_SCHEMES[0].theme
  const theme: ITheme = { ...base, ...out }
  theme.cursorAccent = theme.background
  if (!out.selectionBackground) theme.selectionBackground = base.selectionBackground
  return theme
}

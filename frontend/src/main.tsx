import React from 'react'
import ReactDOM from 'react-dom/client'
// self-hosted terminal font (woff2 bundled by Vite, served from 'self' per CSP) —
// no more silent fallback to Menlo on machines without JetBrains Mono installed
import '@fontsource/jetbrains-mono/400.css'
import '@fontsource/jetbrains-mono/700.css'
import App from './App'
import TooltipLayer from './components/TooltipLayer'
import './index.css'
import { initTheme } from './lib/theme'
import { showFailsafe } from './lib/failsafe'
import { detectLang, I18nProvider, preloadLang } from './lib/i18n'
import { ConfirmProvider } from './lib/confirm'
import { captureLaunch } from './lib/launch'

// xterm 5.x teardown race: when a terminal is disposed mid-transition (split↔tab), a DEFERRED
// `Viewport.syncScrollArea` can still run on the already-disposed terminal and read
// `_renderService.dimensions` (now null) → "undefined (reading 'dimensions')". It is benign — the
// terminal is going away — and originates inside the vendored xterm bundle, which we can't patch.
// Swallow ONLY that exact error (message + xterm origin), so it doesn't surface as an uncaught error.
window.addEventListener('error', (e) => {
  const stack = e.error?.stack || ''
  if (/reading 'dimensions'/.test(e.message || '')
      && (/xterm/.test(e.filename || '') || /syncScrollArea/.test(stack))) {
    e.preventDefault()
    e.stopImmediatePropagation()
  }
}, true)

initTheme()

// Lansarea semnată (`/launch#a=<JWS>`, docs/design/SIGNED-LAUNCH.md): aserţiunea iese din bara de
// adrese ÎNAINTEA primului render şi a oricărui alt cod care citeşte `location`; App o trimite prin POST.
captureLaunch()

// După un deploy, hash-urile chunk-urilor lazy se schimbă: un tab lăsat deschis
// (WebTerm ţine sesiunile în tmux, aşa că oamenii chiar fac asta) încearcă apoi
// să importe un chunk care nu mai există → „Failed to fetch dynamically imported
// module". Vite emite `vite:preloadError` în acel caz; reîncărcăm o dată ca să
// luăm index.html-ul nou (cu hash-urile curente). Throttle prin sessionStorage,
// ca o eroare reală de reţea să nu ne bage într-o buclă de reload.
window.addEventListener('vite:preloadError', () => {
  const now = Date.now()
  const last = Number(sessionStorage.getItem('wt_chunk_reload') || '0')
  if (now - last > 10000) {
    sessionStorage.setItem('wt_chunk_reload', String(now))
    window.location.reload()
  }
})

// iOS Safari nu redimensionează layout-ul când apare tastatura virtuală (doar
// visual viewport-ul) → terminalul și keybar-ul rămâneau sub tastatură. Când
// diferența față de fereastră e mare (= tastatură deschisă), limităm înălțimea
// aplicației la visual viewport; pragul de 80px lasă pinch-zoom-ul în pace.
// Android e rezolvat declarativ (interactive-widget=resizes-content în meta).
const vv = window.visualViewport
if (vv) {
  const applyViewport = () => {
    // DOAR tastatura, nu zoom-ul: un pinch (sau auto-zoom-ul iOS la focus pe un input < 16px)
    // micşorează şi el vv.height, dar atunci `scale > 1`. Dacă am strânge --app-height la un
    // zoom, terminalul s-ar re-potrivi greşit şi rândurile s-ar suprapune (vezi .xterm-helper-
    // textarea în index.css). Cât e zoom activ lăsăm pagina la înălţime plină (pan/zoom normal).
    if (vv.scale <= 1.01 && window.innerHeight - vv.height > 80) {
      document.documentElement.style.setProperty('--app-height', `${Math.round(vv.height)}px`)
    } else {
      document.documentElement.style.removeProperty('--app-height')
    }
  }
  vv.addEventListener('resize', applyViewport)
  applyViewport()
}

// Ultimul gard din interiorul React-ului: un crash de randare de după boot ar
// demonta altfel tot arborele (ecran alb). Predăm eroarea paginii statice de
// failsafe (public/failsafe.js) — cea cu diagnostic + reload + instrucțiuni de
// rollback. Fallback-ul text de mai jos rămâne doar pentru cazul (teoretic) în
// care failsafe.js nu s-a încărcat.
// Fallback-ul apare când providerul i18n poate fi chiar el cauza căderii, deci nu depinde de
// cataloage: un text mic per limbă, ales cu aceeași detecție (preferința salvată, apoi browserul).
const FATAL_TEXT: Record<string, string> = {
  en: 'EverShell hit a fatal error — reload the page.',
  ro: 'EverShell a întâmpinat o eroare fatală — reîncarcă pagina.',
}

class ErrorBoundary extends React.Component<{ children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  componentDidCatch(err: unknown) {
    showFailsafe(err instanceof Error ? `${err.name}: ${err.message}` : String(err))
  }
  render() {
    if (this.state.failed) {
      return (
        <div style={{ padding: 24, fontFamily: 'monospace', color: '#cbd5e1' }}>
          {FATAL_TEXT[detectLang()] ?? FATAL_TEXT.en}
        </div>
      )
    }
    return this.props.children
  }
}

// PF-11: cataloagele de limbă se încarcă leneș; aducem limba salvată/detectată ÎNAINTE de primul
// render, ca un utilizator pe română să nu vadă o clipire de engleză (`en` se rezolvă imediat).
// Best-effort — dacă pică, I18nProvider o reîncearcă după montare (cu fallback pe `en` până atunci).
void preloadLang().finally(() => {
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <ErrorBoundary>
        <I18nProvider>
          <ConfirmProvider>
            <App />
            <TooltipLayer />
          </ConfirmProvider>
        </I18nProvider>
      </ErrorBoundary>
    </React.StrictMode>,
  )
})

// PWA: înregistrăm service worker-ul (public/sw.js) DOAR în producţie — în dev, Vite serveşte
// modulele live şi un SW ar cache-ui şi ar încurca hot-reload-ul. SW-ul e network-first, deci nu
// face aplicaţia „offline-first"; doar o face instalabilă şi supravieţuieşte o cădere de reţea.
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => { /* best-effort */ })
  })
}

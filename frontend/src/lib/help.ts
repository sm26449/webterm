import { getBootVersion } from './api'

/* Ajutor contextual („?") — registrul. Fiecare intrare leagă un loc din UI de:
   - un text scurt în lang/* (`help.<id>.title` / `help.<id>.body`): la ce folosește, când îți trebuie;
   - opțional un exemplu copiabil, construit cu URL-ul instanței (un `curl` gata de lipit);
   - documentul complet din repo, pe tag-ul versiunii care RULEAZĂ — nu pe main, ca textul
     să descrie exact ce ai în față.
   Motivul: un hint dens sub o setare nu mai spune nimic după o lună („la ce erau tokenurile?"),
   iar documentația exista, dar nimic din UI nu ducea la ea. */

const REPO = 'https://github.com/sm26449/webterm'

export const HELP = {
  tokens: { doc: 'docs/AUTOMATION-TOKENS.md#examples',
    example: (o: string) => `curl -s -H "Authorization: Bearer wt_…" ${o}/api/hosts | jq '.[] | {name, online}'` },
  guardrail: { doc: 'docs/GUARDRAIL.md#rules-confirm-vs-block' },
  signingKey: { doc: 'docs/design/SIGNED-UPDATES.md#whose-key' },
  enrollGroups: { doc: 'docs/FLEET.md#bulk-enrollment' },
  deployKeyPolicy: { doc: 'docs/SSH-KEYS.md#deploy-key-policy-settings--security-policy' },
  idleSessions: { doc: 'docs/FEATURES.md#idle-sessions' },
  // 3.7.1: tab-ul de lansare „New session” şi comutatorul lui din Terminal & workspace
  launcher: { doc: 'docs/FEATURES.md#new-session-launcher' },
  askNewSession: { doc: 'docs/FEATURES.md#turning-the-launcher-off' },
  smtp: { doc: 'docs/ALERTS.md#events' },
  webhook: { doc: 'docs/ALERTS.md#channels-email-and-webhook' },
  // 3.9: publicarea evenimentelor pe MQTT (Setări → Alert delivery → Event publishing)
  mqtt: { doc: 'docs/ALERTS.md#event-publishing-mqtt' },
  resourceAlerts: { doc: 'docs/ALERTS.md#resource-thresholds' },
  alertPrefs: { doc: 'docs/ALERTS.md#in-app-history-and-per-event-preferences' },
  taskNotify: { doc: 'docs/ALERTS.md#task-notifications' },
  forwardDomain: { doc: 'docs/PORT-FORWARDING.md#configurable-domain-settings' },
  directBackup: { doc: 'docs/RUNBOOK.md#backuprestore-from-the-application-v1061-no-shell-on-the-server' },
  // 3.8: Setări → Backup → Encryption at rest (carantină, dovada ştergerilor, migrare)
  encryption: { doc: 'docs/INSTALL.md#encryption-at-rest' },
  updatesBadge: { doc: 'docs/HOSTS.md#os-updates-badge' },
  autostart: { doc: 'docs/HOSTS.md#starting-at-boot' },
  mtls: { doc: 'docs/HOSTS.md#client-certificates-mtls' },
  wol: { doc: 'docs/HOSTS.md#wake-on-lan' },
  tags: { doc: 'docs/HOSTS.md#tags' },
  require2fa: { doc: 'docs/HOSTS.md#require-2fa-step-up' },
  credentialPolicy: { doc: 'docs/HOSTS.md#credential-policies' },
  enrollTtl: { doc: 'docs/HOSTS.md#install-links-and-their-ttl' },
  hostTest: { doc: 'docs/HOSTS.md#testing-a-connection' },
  hostsCsv: { doc: 'docs/HOSTS.md#export-and-import-csv' },
  aiTools: { doc: 'docs/AI-TOOLS.md#what-it-is-for' },
  toolbox: { doc: 'docs/DATABASE-TOOLBOX.md#connections--one-click-to-a-database-cli' },
  forwardsSso: { doc: 'docs/SSO.md#register-a-webterm-instance-in-your-idp' },
  securitySummary: { doc: 'docs/SECURITY-SUMMARY.md#what-the-card-checks' },
  replayLinks: { doc: 'docs/FEATURES.md#replay-links' },
  roles: { doc: 'docs/ROLES.md#giving-someone-access' },
  customRoles: { doc: 'docs/ROLES.md#custom-roles' },
  ssoMapping: { doc: 'docs/ROLES.md#sso-group-mapping' },
  scim: { doc: 'docs/SSO.md#scim-provisioning-3611' },
  timeBound: { doc: 'docs/ROLES.md#time-bound-roles' },
  crownJewel: { doc: 'docs/ROLES.md#crown-jewel-hosts' },
  certificates: { doc: 'docs/INSTALL.md#tls-certificates-monitoring-and-renewal' },
  health: { doc: 'docs/INSTALL.md#system-health' },
  transfers: { doc: 'docs/TRANSFERS.md#a-paste-is-a-paste-3616' },
  rootMove: { doc: 'docs/TRANSFERS.md#why-cant-i-upload-into-a-root-owned-folder-369' },
  splitViews: { doc: 'docs/SPLIT-VIEWS.md#split-views' },
  // 3.7.1 (audit UX Setări, „? lipsă"): Account & security, Audit, Appearance, Backup, fus orar, versiune
  account: { doc: 'docs/SECURITY-FEATURES.md#overview' },
  devices: { doc: 'docs/SECURITY-FEATURES.md#overview' },
  passkeys: { doc: 'docs/SECURITY-FEATURES.md#overview' },
  totp: { doc: 'docs/RUNBOOK.md#5-locked-out-of-your-own-account' },
  audit: { doc: 'docs/CONFIGURATION.md#sign-in-sessions-audit' },
  appearance: { doc: 'docs/FEATURES.md#appearance--accessibility' },
  timezone: { doc: 'docs/FEATURES.md#appearance--accessibility' },
  versionCheck: { doc: 'docs/CONFIGURATION.md#gateway-env' },
  backup: { doc: 'docs/RUNBOOK.md#backuprestore-from-the-application-v1061-no-shell-on-the-server' },
} satisfies Record<string, { doc: string; example?: (origin: string) => string }>

export type HelpId = keyof typeof HELP

/** Ref-ul de git pentru documentație: tag-ul versiunii care rulează (`v3.5.1`), sau `main` cât
    timp versiunea nu e încă știută (primul răspuns API n-a venit) ori e un build de dev. */
export function docsRef(version: string | null = getBootVersion()): string {
  return version && /^\d+\.\d+\.\d+$/.test(version) ? `v${version}` : 'main'
}

export function docsUrl(doc: string, version?: string | null): string {
  return `${REPO}/blob/${docsRef(version)}/${doc}`
}

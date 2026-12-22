import { describe, expect, it } from 'vitest'
import { readFirstCommands } from './installCommand'

describe('readFirstCommands', () => {
  it('splits the sudo command into a private download and a run', () => {
    expect(readFirstCommands('curl -fsS https://gw/install/T.sh | sudo sh')).toEqual({
      download: 'cd ~ && (umask 077; curl -fsS https://gw/install/T.sh -o evershell-install.sh)',
      run: 'sudo sh evershell-install.sh',
    })
  })
  it('keeps the password header on the download and options on the run', () => {
    expect(readFirstCommands('curl -fsSk -H "X-Enroll-Pass: p.w" https://gw/install/group/G.sh | sh -s -- --no-tmux'))
      .toEqual({
        download: 'cd ~ && (umask 077; curl -fsSk -H "X-Enroll-Pass: p.w" https://gw/install/group/G.sh -o evershell-install.sh)',
        run: 'sh evershell-install.sh --no-tmux',
      })
  })
  it('returns null for anything else', () => {
    expect(readFirstCommands('wget -qO- x | sh')).toBeNull()
    expect(readFirstCommands('curl x | sh; rm -rf /')).toBeNull()
  })
})

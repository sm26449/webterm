"""Arhiva temporară de la „Download as .tgz" nu e citibilă de alţi utilizatori ai hostului.

De ce există fişierul: verificarea de securitate din 2026-12-16 a arătat că arhiva, pusă lângă
ţintă, ieşea 0644. Un utilizator local care putea lista directorul-părinte citea din ea fişiere
pe care direct nu avea voie să le citească (un director 0700 arhivat de un agent root). Testul
rulează comanda REALĂ compusă de gateway, într-un shell, sub umask-ul obişnuit.
"""
import asyncio
import os
import stat
import subprocess
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from app import core  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


class FakeAgent:
    def __init__(self):
        self.cmds = []

    async def run_command(self, cmd, cmd_timeout=0):
        self.cmds.append(cmd)
        r = subprocess.run(["sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return {"ok": True, "exit_code": r.returncode, "stderr": r.stderr.decode()}


async def main():
    base = tempfile.mkdtemp()
    os.mkdir(os.path.join(base, "private"), 0o700)
    with open(os.path.join(base, "private", "server.key"), "w") as f:
        f.write("KEY\n")
    fake = FakeAgent()
    real = core.agent_or_raise
    core.agent_or_raise = lambda host_id: fake
    old = os.umask(0o022)                  # umask-ul unui agent pornit de systemd sau cron
    try:
        tmp = await core.fs_archive_prepare(1, os.path.join(base, "private"))
    finally:
        os.umask(old)
        core.agent_or_raise = real
    st = os.stat(tmp)
    check("arhiva temporară există şi are conţinut", st.st_size > 0)
    check("arhiva temporară e 0600 (nimeni altcineva nu o citeşte)", stat.S_IMODE(st.st_mode) == 0o600,
          oct(stat.S_IMODE(st.st_mode)))
    names = subprocess.run(["tar", "-tzf", tmp], stdout=subprocess.PIPE).stdout.decode().split()
    check("arhiva conţine folderul cerut", "private/server.key" in names, str(names))
    check("umask-ul e în comandă, înaintea lui tar", fake.cmds and fake.cmds[0].startswith("umask 077; tar "),
          str(fake.cmds))
    print(f"\n{ok}/{total}")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)

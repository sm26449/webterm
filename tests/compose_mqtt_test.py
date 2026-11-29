"""The bundled MQTT broker in compose (3.9, docs/design/EVENT-PUBLISHING.md §14.1).

Verifică ambele stack-uri (docker-compose.yml, docker-compose.prod.yml), static (YAML) şi randat
(`docker compose config` cu şi fără `--profile mqtt`, când docker compose există):
- `mosquitto` doar sub profilul `mqtt`, imagine fixată exact pe `@sha256`, aceeaşi în ambele fişiere;
- NICIUN `ports:` / `expose:` şi NICIO etichetă (Traefik-ul de producţie citeşte orice container
  etichetat de pe host); întărit ca restul (user 1883, read-only, cap_drop ALL, plafoane);
- montările corecte: configuraţia şi secrets/mosquitto/broker read-only, volumul de date scriibil,
  cheia CA-ului (secrets/mosquitto/ca) în afara oricărei montări;
- doar reţele interne; aplicaţia pe `mqtt`, NU pe `mqtt-clients` (un consumator vede brokerul, nu
  aplicaţia); Traefik pe niciuna;
- aplicaţia merge fără profil: sursa gestionată e un DIRECTOR montat (nu un `secrets:` care ar cere
  un fişier), niciun secret al brokerului referit în afara profilului; toate WEBTERM_MQTT_* pasate;
- mosquitto.conf livrat (allow_anonymous false, Dynamic Security, un singur listener TLS 8883,
  limitele din §14.1), trusa de deploy (Dockerfile, upgrade.sh, install.sh) îl duce pe host;
- deploy.sh: COMPOSE_PROFILES tratat ca mulţime la ambele locuri; nimeni nu scrie WEBTERM_MQTT_ENABLED.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FILES = ("docker-compose.yml", "docker-compose.prod.yml")
PIN = re.compile(r"^docker\.io/library/eclipse-mosquitto:2\.0\.\d+@sha256:[0-9a-f]{64}$")
MQTT_VARS = ("ENABLED", "URL", "USERNAME", "PASSWORD", "PASSWORD_FILE", "CA_FILE", "PREFIX", "NAME")

ok = total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def vol_parts(v):
    """A short-syntax volume → (source, target, read_only); the long syntax as rendered."""
    if isinstance(v, dict):
        return v.get("source", ""), v.get("target", ""), bool(v.get("read_only"))
    parts = v.split(":")
    return parts[0], parts[1] if len(parts) > 1 else "", len(parts) > 2 and "ro" in parts[2].split(",")


def nets(svc):
    n = svc.get("networks") or []
    return set(n if isinstance(n, list) else n.keys())


def service_checks(fname, doc):
    print("── %s (static)" % fname)
    svcs = doc.get("services", {})
    m = svcs.get("mosquitto")
    check("%s: a mosquitto service" % fname, isinstance(m, dict))
    if not isinstance(m, dict):
        return None
    check("%s: only under the `mqtt` profile" % fname, m.get("profiles") == ["mqtt"], m.get("profiles"))
    check("%s: image pinned exactly (2.0.x@sha256)" % fname, bool(PIN.match(m.get("image", ""))), m.get("image"))
    check("%s: no ports, no expose" % fname, "ports" not in m and "expose" not in m)
    check("%s: no labels at all (prod Traefik reads every labelled container)" % fname, "labels" not in m)
    check("%s: hardened (user 1883, read-only, cap_drop ALL, no-new-privileges)" % fname,
          m.get("user") == "1883:1883" and m.get("read_only") is True and m.get("cap_drop") == ["ALL"]
          and "no-new-privileges:true" in (m.get("security_opt") or []), m)
    check("%s: memory and pids limits" % fname, bool(m.get("mem_limit")) and bool(m.get("pids_limit")))
    vols = [vol_parts(v) for v in m.get("volumes") or []]
    tgt = {t: (s, ro) for s, t, ro in vols}
    check("%s: config mounted read-only" % fname,
          tgt.get("/mosquitto/config/mosquitto.conf") == ("./deploy/mosquitto/mosquitto.conf", True), tgt)
    check("%s: only secrets/mosquitto/broker, read-only, at /mosquitto/secrets" % fname,
          tgt.get("/mosquitto/secrets") == ("./secrets/mosquitto/broker", True), tgt)
    check("%s: a writable data volume" % fname, tgt.get("/mosquitto/data") == ("mosquitto-data", False), tgt)
    check("%s: the CA key directory is mounted nowhere" % fname,
          not any(s.rstrip("/") in ("./secrets", "./secrets/mosquitto", "./secrets/mosquitto/ca")
                  or s.startswith("./secrets/mosquitto/ca") for s, _, _ in
                  (vol_parts(v) for svc in svcs.values() for v in (svc.get("volumes") or []))))
    check("%s: mosquitto on the internal networks only" % fname, nets(m) == {"mqtt", "mqtt-clients"}, nets(m))
    n = doc.get("networks") or {}
    check("%s: mqtt and mqtt-clients are internal" % fname,
          (n.get("mqtt") or {}).get("internal") is True and (n.get("mqtt-clients") or {}).get("internal") is True, n)
    app = svcs.get("app") or {}
    check("%s: the app is on `mqtt`, NOT on `mqtt-clients`" % fname, "mqtt" in nets(app)
          and "mqtt-clients" not in nets(app), nets(app))
    t = svcs.get("traefik") or svcs.get("caddy") or {}
    check("%s: the proxy is on no MQTT network" % fname, not (nets(t) & {"mqtt", "mqtt-clients"}), nets(t))
    avols = {vol_parts(v)[1]: vol_parts(v) for v in app.get("volumes") or []}
    check("%s: the app reads the managed source from a DIRECTORY mount, read-only" % fname,
          avols.get("/run/webterm-mqtt") == ("./secrets/mqtt-client", "/run/webterm-mqtt", True), avols)
    sec = doc.get("secrets") or {}
    check("%s: no broker secret referenced through `secrets:` (they would be required without the profile)" % fname,
          not [k for k, v in sec.items() if "mosquitto" in json.dumps(v) or "mqtt" in k], list(sec))
    env = app.get("environment") or {}
    keys = set(env) if isinstance(env, dict) else {e.split("=", 1)[0] for e in env}
    missing = ["WEBTERM_MQTT_" + v for v in MQTT_VARS if "WEBTERM_MQTT_" + v not in keys]
    check("%s: every WEBTERM_MQTT_* reaches the app" % fname, not missing, missing)
    check("%s: WEBTERM_MQTT_ENABLED defaults to empty (never on)" % fname,
          str(env.get("WEBTERM_MQTT_ENABLED", "")) in ("${WEBTERM_MQTT_ENABLED:-}", ""), env.get("WEBTERM_MQTT_ENABLED"))
    check("%s: mosquitto-data is a declared volume" % fname, "mosquitto-data" in (doc.get("volumes") or {}))
    return m.get("image")


def traefik_network_rendered(fname, doc, label):
    """Review H1: every Traefik-labelled service on more than one network names the network Traefik
    must use, and that network is one the service is actually on (its rendered name)."""
    nets_doc = doc.get("networks") or {}
    bad = []
    for name, svc in (doc.get("services") or {}).items():
        labels = svc.get("labels") or {}
        if not any(k.startswith("traefik.") for k in labels):
            continue
        attached = list((svc.get("networks") or {}).keys())
        if len(attached) <= 1:
            continue
        real = {(nets_doc.get(n) or {}).get("name", n) for n in attached}
        if labels.get("traefik.docker.network") not in real:
            bad.append((name, labels.get("traefik.docker.network"), sorted(real)))
    check("%s %s: every Traefik-labelled multi-network service sets traefik.docker.network to one of its networks"
          % (fname, label), not bad and bool(doc), bad)


def traefik_network_static(fname, doc):
    bad = []
    for name, svc in (doc.get("services") or {}).items():
        labels = svc.get("labels") or []
        lab = labels if isinstance(labels, list) else ["%s=%s" % kv for kv in labels.items()]
        if not any(str(x).startswith("traefik.") for x in lab) or len(nets(svc)) <= 1:
            continue
        val = [x.split("=", 1)[1] for x in lab if str(x).startswith("traefik.docker.network=")]
        if val != ["${WEBTERM_TRAEFIK_NETWORK:-${COMPOSE_PROJECT_NAME}_webterm}"]:
            bad.append((name, val))
    check("%s: Traefik-labelled services on >1 network set traefik.docker.network (static)" % fname, not bad, bad)


def rendered_checks(fname):
    print("── %s (rendered by docker compose)" % fname)
    tmp = tempfile.mkdtemp()
    try:
        # o copie fără secrets/ şi fără .env: aplicaţia trebuie să se randeze fără nimic din profil
        shutil.copy(os.path.join(ROOT, fname), os.path.join(tmp, fname))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "COMPOSE_"))}
        env.update(WEBTERM_DOMAIN="term.example.org", LETSENCRYPT_EMAIL="ops@example.org")
        out = {}
        for prof in ((), ("--profile", "mqtt")):
            r = subprocess.run(["docker", "compose", *prof, "-f", fname, "config", "--format", "json"], cwd=tmp,
                               env=env, capture_output=True, text=True, timeout=60)
            check("%s renders %s" % (fname, "with the mqtt profile" if prof else "without a profile"),
                  r.returncode == 0, r.stderr[-300:])
            out[bool(prof)] = json.loads(r.stdout) if r.returncode == 0 else {}
        r = subprocess.run(["docker", "compose", "--profile", "*", "-f", fname, "config", "--format", "json"], cwd=tmp,
                           env=env, capture_output=True, text=True, timeout=60)
        out["all"] = json.loads(r.stdout) if r.returncode == 0 else {}
        for k, label in ((False, "without a profile"), (True, "with the mqtt profile"), ("all", "with every profile")):
            traefik_network_rendered(fname, out[k], label)
        off, on = out[False].get("services", {}), out[True].get("services", {})
        check("%s without the profile: no mosquitto, the app is there" % fname, "mosquitto" not in off and "app" in off)
        app = off.get("app") or {}
        mnt = [v for v in app.get("volumes") or [] if v.get("target") == "/run/webterm-mqtt"]
        check("%s without the profile: the app's managed-source mount is a read-only bind of a directory" % fname,
              len(mnt) == 1 and mnt[0].get("type") == "bind" and mnt[0].get("read_only") is True
              and mnt[0].get("source", "").endswith("/secrets/mqtt-client"), mnt)
        nets_on = out[True].get("networks", {})
        m = on.get("mosquitto") or {}
        check("%s with the profile: mosquitto, no published port, no label" % fname,
              bool(m) and not m.get("ports") and not m.get("labels"), {k: m.get(k) for k in ("ports", "labels")})
        check("%s with the profile: its networks are internal" % fname,
              all(nets_on.get(n, {}).get("internal") for n in (m.get("networks") or {})), m.get("networks"))
        srcs = {v.get("target"): (v.get("source", ""), v.get("read_only", False)) for v in m.get("volumes") or []}
        check("%s with the profile: mounts as declared" % fname,
              srcs.get("/mosquitto/secrets", ("", False))[0].endswith("/secrets/mosquitto/broker")
              and srcs["/mosquitto/secrets"][1] and srcs.get("/mosquitto/config/mosquitto.conf", ("", False))[1]
              and srcs.get("/mosquitto/data", ("x", True))[1] is False, srcs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def conf_checks():
    print("── deploy/mosquitto/mosquitto.conf")
    lines = [ln.split("#", 1)[0].strip() for ln in read("deploy/mosquitto/mosquitto.conf").splitlines()]
    lines = [ln for ln in lines if ln]
    kv = {}
    for ln in lines:
        k, _, v = ln.partition(" ")
        kv.setdefault(k, []).append(v.strip())
    want = {"allow_anonymous": "false", "per_listener_settings": "false",
            "plugin": "/usr/lib/mosquitto_dynamic_security.so",
            "plugin_opt_config_file": "/mosquitto/secrets/dynamic-security.json", "tls_version": "tlsv1.2",
            "persistence": "true", "max_packet_size": "524288", "max_connections": "32",
            "max_queued_messages": "1000", "max_queued_bytes": "16777216", "persistent_client_expiration": "2d",
            "max_keepalive": "300", "memory_limit": "134217728", "log_dest": "stdout",
            "certfile": "/mosquitto/secrets/server.crt", "keyfile": "/mosquitto/secrets/server.key"}
    bad = {k: kv.get(k) for k, v in want.items() if kv.get(k) != [v]}
    check("mosquitto.conf: every §14.1 setting, once", not bad, bad)
    check("mosquitto.conf: exactly one listener, TLS on 8883 (no 1883)", kv.get("listener") == ["8883"], kv.get("listener"))
    check("mosquitto.conf: no password file, ACL file or anonymous fallback",
          not ({"password_file", "acl_file", "allow_zero_length_clientid"} & set(kv)))
    print("── the deploy kit carries it to the host")
    df = read("Dockerfile")
    check("Dockerfile copies deploy/mosquitto into the deploy kit",
          "deploy/mosquitto/mosquitto.conf deploy/mosquitto/README.md ./deploy-kit/deploy/mosquitto/" in df)
    up = read("upgrade.sh")
    check("upgrade.sh syncs deploy/mosquitto/*", "deploy/mosquitto/mosquitto.conf deploy/mosquitto/README.md" in up)
    check("upgrade.sh creates the empty client directory (also with the profile off)",
          "mkdir -p secrets/mqtt-client" in up)
    check("upgrade.sh refuses the mqtt profile without provisioned files, and never provisions",
          "secrets/mosquitto/provision.json" in up and "mqtt-provision" not in up)
    ins = read("install.sh")
    check("install.sh installs deploy/mosquitto and the client directory", '"$FILES_SRC/deploy/mosquitto/mosquitto.conf"' in ins
          and 'install -d -m 0700 -o 10001 -g 10001 "$SECRETS_DIR/mqtt-client"' in ins)
    check("deploy/mosquitto/README.md exists", os.path.isfile(os.path.join(ROOT, "deploy/mosquitto/README.md")))


def deploy_checks():
    print("── deploy.sh / install.sh: COMPOSE_PROFILES is a set; publishing is never enabled by a script")
    dep = read("deploy.sh")
    check("deploy.sh no longer sets COMPOSE_PROFILES outright", 'set_env COMPOSE_PROFILES "authentik"' not in dep
          and 'COMPOSE_PROFILES="authentik"' not in dep)
    check("deploy.sh: both authentik sites use the set test", dep.count("profile_has authentik") >= 2
          and "grep -qw authentik" not in dep)
    check("install.sh no longer sets COMPOSE_PROFILES outright", 'set_env COMPOSE_PROFILES "authentik"' not in read("install.sh"))
    for f in ("deploy.sh", "install.sh", "upgrade.sh", "gateway/app/mqttprovision.py"):
        check("%s never writes WEBTERM_MQTT_ENABLED" % f, not re.search(r"WEBTERM_MQTT_ENABLED\s*[=\"]|set_env\s+WEBTERM_MQTT_ENABLED",
                                                                       read(f)))
    check("review L8: deploy.sh mounts only secrets/mosquitto and secrets/mqtt-client for provisioning",
          '-v "$SECRETS_DIR:/out"' not in dep and '-v "$SECRETS_DIR/mosquitto:/out/mosquitto" '
          '-v "$SECRETS_DIR/mqtt-client:/out/mqtt-client"' in dep)
    m = re.search(r"^profile_has\(\) \{.*?^\}\nprofile_add\(\) \{.*?^\}\n", dep, re.S | re.M)
    check("deploy.sh defines profile_has / profile_add", bool(m))
    if not m or not shutil.which("bash"):
        return
    script = "set_env() { :; }\n" + m.group(0) + r'''
t() { COMPOSE_PROFILES="$1"; profile_add "$2"; printf '%s|' "$COMPOSE_PROFILES"; }
t "" mqtt; t authentik mqtt; t mqtt authentik; t "authentik, mqtt" mqtt; t mqttx mqtt
COMPOSE_PROFILES="authentik,mqtt"; profile_has mqtt && printf 'has|'
COMPOSE_PROFILES="mqttx"; profile_has mqtt || printf 'not|'
'''
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
    check("profile_add merges into the set, profile_has matches whole names",
          r.stdout == "mqtt|authentik,mqtt|mqtt,authentik|authentik, mqtt|mqttx,mqtt|has|not|", r.stdout + r.stderr)


def main():
    images = []
    for f in FILES:
        doc = yaml.safe_load(read(f))
        images.append(service_checks(f, doc))
        traefik_network_static(f, doc)
    check("the same Mosquitto pin in both files", len(set(images)) == 1 and images[0], images)
    conf_checks()
    deploy_checks()
    if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0 \
            if shutil.which("docker") else False:
        for f in FILES:
            rendered_checks(f)
    else:
        print("  SKIP rendered checks: docker compose is not available here (CI's runner has it)")
    print(f"\n{ok}/{total} checks passed")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()

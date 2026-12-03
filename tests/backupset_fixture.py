"""Fixture for backup sets (§12.10.2), shared by phase 3's test and phase 4's restore tests.

Not a suite (no `_test` suffix): helpers that read a set written by `backupstore.write_run` with a
real gateway source (socket or in process), so the bytes are authenticated end to end:

  * `verify_set(root, passphrase, hk)`: every committed index of the current set read in full
    (header MAC, chunks, final, EOF, prefix = name), its WTS1 opened under the MK with manifest
    `wts-content-3` whose `external` list equals the directory and whose `set` names the index, and
    every object deep-checked (header = entry, plaintext SHA-256 and length).
  * `write_bundle(root, passphrase, out_dir)`: the newest index turned into a restore bundle
    (WTBK2 content 3: prefix ‖ WTS1 ‖ each object's plaintext in directory order) with
    `backupset.BundleWriter`: the authenticated bundle fixture the phase-4 bundle route consumes.
"""
import hashlib
import io
import json
import os
import tarfile
import zlib

from app import backupset as bs
from app import snapshot as wts


def _current(root, passphrase):
    for name in sorted(os.listdir(root)):
        if not name.startswith("set-"):
            continue
        with open(os.path.join(root, name, "SET"), "rb") as f:
            blob = f.read()
        try:
            return os.path.join(root, name), bs.open_set(blob, passphrase)
        except bs.wtbk.WtbkError:
            continue
    raise ValueError("no set opens with this passphrase")


def _index(sd, sk, passphrase, name):
    seq, run = bs.parse_index_name(name)
    p = os.path.join(sd, name)
    with open(p, "rb") as f:
        r = bs.IndexReader(f, passphrase, file_len=os.path.getsize(p), set_id=sk.set_id, seq=seq, run_id=run,
                           max_wts=1 << 40)
        w = r.wts()
        core = b"".join(iter(lambda: w.read(1 << 20), b""))
        r.finish()
    return r, core


def _manifest(core, mk, inst):
    r = wts.Reader(io.BytesIO(core))
    r.unlock(mk=mk, installation_id=inst)
    plain = zlib.decompress(b"".join(r.chunks()), 31)
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as t:
        for m in t.getmembers():
            if m.name == "wts-manifest.json":
                return json.loads(t.extractfile(m).read())
    raise ValueError("no manifest")


def _object(sd, sk, entry):
    g, sha, n = entry
    p = os.path.join(sd, "objects", bs.object_shard(g), bs.object_name(g, sha))
    with open(p, "rb") as f:
        r = bs.ObjectReader(f, sk, file_len=os.path.getsize(p), expect=entry)
        data = b"".join(iter(lambda: r.read(1 << 20), b""))
        r.finish()
    if len(data) != n or hashlib.sha256(data).digest() != sha:
        raise ValueError("object %s" % g.hex())
    return data


def verify_set(root, passphrase, hk):
    """→ (ok, why)."""
    try:
        sd, sk = _current(root, passphrase)
        names = sorted(x for x in os.listdir(sd) if x.startswith("idx-"))
        if not names:
            return False, "no index"
        for name in names:
            r, core = _index(sd, sk, passphrase, name)
            man = _manifest(core, hk.mk, hk.ring.installation_id)
            d = r.directory
            if man["format"] != "wts-content-3" or man["set"]["set_id"] != sk.set_id.hex() \
                    or man["set"]["run_id"] != d.run_id.hex() \
                    or [(bytes.fromhex(e["gen"]), bytes.fromhex(e["sha256"]), e["phys_len"]) for e in man["external"]] \
                    != list(d.entries):
                return False, "%s: manifest ≠ directory" % name
            for e in d.entries:
                _object(sd, sk, e)
        return True, ""
    except Exception as e:  # noqa: BLE001
        return False, "%s: %s" % (type(e).__name__, e)


def write_bundle(root, passphrase, out_dir):
    """The newest index → `out_dir/bundle.wtbk`. → {bundle, index, index_unpacked, set_id, run_id}."""
    sd, sk = _current(root, passphrase)
    name = sorted(x for x in os.listdir(sd) if x.startswith("idx-"))[-1]
    r, core = _index(sd, sk, passphrase, name)
    d = r.directory
    os.makedirs(out_dir, 0o700, exist_ok=True)
    path = os.path.join(out_dir, "bundle.wtbk")
    with open(path, "wb") as f:
        w = bs.BundleWriter(f, passphrase, d, index_unpacked_len=r.unpacked_len,
                            wts_sha256=hashlib.sha256(core).digest(), log2n=15)
        w.write(core)
        for e in d.entries:
            w.write(_object(sd, sk, e))
        w.close()
    return {"bundle": path, "index": name, "index_unpacked": r.unpacked_len, "set_id": sk.set_id,
            "run_id": d.run_id}

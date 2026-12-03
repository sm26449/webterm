"""Backup sets in backup.sh / restore.sh (phase 5 and its review): the set half of
host_backup_script_test, split out so each suite stays well under run-tests.sh's per-suite limit.
Same harness (Env, fake docker, helpers); only the selection differs."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import host_backup_script_test as hb  # noqa: E402

if __name__ == "__main__":
    hb.main(only_sets=True)

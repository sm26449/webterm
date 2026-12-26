#!/usr/bin/env bash
# Versiunea afișată ↔ GATEWAY_VERSION: badge-ul din README, pinurile de imagine de la instalare
# și exemplele care spun „instalează release-ul curent” (`git checkout vX.Y.Z`,
# `deploy.sh vX.Y.Z`, `upgrade.sh vX.Y.Z`) din README, docs/ și site/. O SINGURĂ sursă pentru CI
# (`unit-tests`) și pentru `ci-local.sh unit`, ca la check-doc-counts.sh.
# De ce și exemplele: auditul din 2026-12-26 a găsit docs/INSTALL.md trimițând operatorii la
# v3.6.25 când release-ul era v3.13.1 — verificarea veche acoperea doar badge-ul și pinurile.
# Exemplele istorice se scriu fără patch complet („v3.8.x”), deci nu intră în verificare.
# Exit 0 = ok, 1 = nepotrivire (cu comanda de reparare afișată).
cd "$(dirname "$0")/.." || exit 2
V=$(grep -m1 '^GATEWAY_VERSION' gateway/app/config.py | cut -d'"' -f2)
[ -n "$V" ] || { echo "GATEWAY_VERSION not found in gateway/app/config.py"; exit 2; }
rc=0

if grep -q "version-v$V-blue" README.md; then
  echo "version pins: README badge = v$V"
else
  echo "README.md: the badge does not show v$V (run: sed -i 's|version-v[0-9.]*-blue|version-v$V-blue|' README.md)"
  rc=1
fi

# un pin rămas în urmă e mai rău decât `:latest`, fiindcă arată deliberat
BAD=$(grep -rn 'ghcr\.io/[^ }"]*/webterm:[^ }"]*' \
        .env.prod.example docker-compose.yml docker-compose.prod.yml install.sh \
      | grep -v ":v$V" || true)
if [ -z "$BAD" ]; then
  echo "version pins: image pins = v$V"
else
  echo "image pin drifted from GATEWAY_VERSION ($V):"; echo "$BAD"
  echo "fix: sed -i 's|/webterm:[^ }\"]*|/webterm:v$V|g' .env.prod.example docker-compose.yml docker-compose.prod.yml install.sh"
  rc=1
fi

# site/ e inclus: actualizarea lui era un pas manual uitat după release
DOCS=$(ls README.md docs/*.md site/*.html site/ro/*.html 2>/dev/null)
BAD=$(grep -nE '(git checkout|deploy\.sh|upgrade\.sh) v[0-9]+\.[0-9]+\.[0-9]+' $DOCS \
      | grep -vE "(git checkout|deploy\.sh|upgrade\.sh) v$V([^0-9.]|\$)" || true)
if [ -z "$BAD" ]; then
  echo "version pins: install examples = v$V"
else
  echo "install examples name another release than GATEWAY_VERSION ($V):"; echo "$BAD"
  echo "fix: change the tag to v$V (write a historical example as vX.Y.x, without a full patch)"
  rc=1
fi
exit $rc

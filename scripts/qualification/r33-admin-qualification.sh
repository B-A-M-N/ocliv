#!/usr/bin/env bash
set -euo pipefail
umask 077

CHECK_ONLY=0
if [[ ${1:-} == --check ]]; then
    CHECK_ONLY=1
    shift
fi
if [[ $# != 5 ]]; then
    echo 'Usage: r33-admin-qualification.sh [--check] STAGE EXPECTED_HOST BUNDLE QUAL_RECEIPT MANIFEST_SHA256' >&2
    exit 2
fi
if [[ $(hostname) != "$2" || $(uname -m) != aarch64 ]]; then
    echo 'This qualification runner requires the designated ARM64 staging host.' >&2
    exit 2
fi
if (( !CHECK_ONLY && EUID != 0 )); then
    echo 'Run the qualification through interactive sudo.' >&2
    exit 2
fi

STAGE=$(realpath -e -- "$1")
STAGE_USER=${SUDO_USER:-$(id -un)}
STAGE_HOME=$(getent passwd "$STAGE_USER" | cut -d : -f 6)
if [[ $STAGE_USER == root || -z $STAGE_HOME || $STAGE != "$STAGE_HOME/"* || ! -d $STAGE ]]; then
    echo 'Use a dedicated staging directory under the invoking non-root user home.' >&2
    exit 2
fi
STAGE_GROUP=$(id -gn "$STAGE_USER")
BUNDLE=$(realpath -e -- "$3")
QUAL=$(realpath -e -- "$4")
MANIFEST_SHA=$5
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
if [[ $BUNDLE != "$STAGE/"* || $QUAL != "$STAGE/"* || $ROOT != "$STAGE/"* || ! $MANIFEST_SHA =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Use existing stage paths and an exact candidate manifest digest.' >&2
    exit 2
fi

verify_digest() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status ||
        { echo "Input digest mismatch for $2" >&2; exit 1; }
}
verify_inputs() {
    local root=$1 bundle=$2 qual=$3
    verify_digest 5bd97f78334c9da876973b0bb30c857e59367fba3342c16e458dc44df9f01ae8 "$root/scripts/qualification/qualify-candidate-systemd.sh"
    verify_digest 5717cef6b94e6ca8c9510c559fa45769c904536529b358695a7b36852e58b77a "$root/scripts/qualification/rehearse-prod-migration.py"
    verify_digest 549f7fcd1e1b74278eed78e24a50055ba64b34cf699da8daeafbd0315fb168fd "$root/scripts/qualification/production_snapshot.py"
    verify_digest d0c5f38d4a78e2ffc34fd9e8245b7e0b13f59c48f1e85fff3f52b39709a07416 "$root/packaging/systemd/ocliv-relay.service"
    verify_digest 60b48f3f406a728ac3ce086656593b8b3cdcacba21cdfab0b93f0b429e30ec1d "$root/internal/installer/release-trust.json"
    verify_digest "$MANIFEST_SHA" "$bundle/release-manifest.json"
    "$root/scripts/qualification/qualify-candidate-systemd.sh" --dry-run-contract --release-dir "$bundle"
    python3 - "$bundle/release-manifest.json" "$qual" "$MANIFEST_SHA" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    manifest = json.load(f)
with open(sys.argv[2], encoding="utf-8") as f:
    qual = json.load(f)
fields = {
    "candidate_commit": manifest["commit"],
    "manifest_sha256": sys.argv[3],
    "release_sequence": manifest["release_sequence"],
    "signing_key_id": manifest["signing_key_id"],
    "schema_version": 29,
    "qual_binary_sha256": manifest["artifacts"]["ocliv-linux-arm64"]["sha256"],
    "sbom_actual_sha256": manifest["provenance"]["sbom"]["sha256"],
    "mode": "strict-production",
    "ok": True,
    "skip_count": 0,
    "fail_count": 0,
    "scratch_cleanup_ok": True,
    "ephemeral_state_retained": False,
}
if any(qual.get(field) != expected for field, expected in fields.items()):
    sys.exit("Strict ARM64 receipt or candidate identity differs from the intended V29 release")
PY
}

if (( CHECK_ONLY )); then
    TMPDIR="$STAGE" verify_inputs "$ROOT" "$BUNDLE" "$QUAL"
    echo R33_ADMIN_PRECHECK_OK
    exit 0
fi

RUN_DIR=$(mktemp -d "$STAGE/r33-admin.XXXXXXXX")
WORK="$RUN_DIR/work"
snapshot() {
    systemctl show ocliv-relay.service caddy.service -p Id -p ActiveState -p MainPID -p InvocationID
    sha256sum /usr/local/bin/ocliv /etc/caddy/Caddyfile
}
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -f $RUN_DIR/production-before.log ]]; then
        if ! snapshot >"$RUN_DIR/production-after.log" ||
            ! cmp -s "$RUN_DIR/production-before.log" "$RUN_DIR/production-after.log"; then
            echo 'Production identity comparison failed.' >&2
            rc=1
        fi
    fi
    cd /
    if ! rm -rf -- "$WORK"; then rc=1; fi
    if ! chown -R -- "$STAGE_USER:$STAGE_GROUP" "$RUN_DIR"; then rc=1; fi
    printf 'EVIDENCE_DIR=%s\n' "$RUN_DIR"
    if (( rc == 0 )); then echo R33_ADMIN_QUALIFICATION_OK; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

mkdir -p "$WORK"/{scripts/qualification,packaging/systemd,internal/installer,bundle}
chmod 0700 "$WORK"
export TMPDIR="$WORK"
cd "$WORK"
install -m 0700 "$ROOT/scripts/qualification/qualify-candidate-systemd.sh" scripts/qualification/
install -m 0600 "$ROOT/scripts/qualification/"{rehearse-prod-migration.py,production_snapshot.py} scripts/qualification/
install -m 0600 "$ROOT/packaging/systemd/ocliv-relay.service" packaging/systemd/
install -m 0600 "$ROOT/internal/installer/release-trust.json" internal/installer/
install -m 0700 "$BUNDLE/ocliv-linux-arm64" bundle/
install -m 0600 "$BUNDLE/"{release-manifest.json,release-manifest.json.sig,sbom.cdx.json} bundle/
install -m 0600 "$QUAL" qual-receipt.json
verify_inputs "$WORK" "$WORK/bundle" "$WORK/qual-receipt.json"

snapshot >"$RUN_DIR/production-before.log"
snapshot_status=0
python3 scripts/qualification/rehearse-prod-migration.py \
    --bin "$WORK/bundle/ocliv-linux-arm64" --src-db /var/lib/ocliv/ocliv.db \
    --expected-source-db /var/lib/ocliv/ocliv.db --production-gate \
    --qualification-receipt "$WORK/qual-receipt.json" --receipt-out "$RUN_DIR/migration.json" \
    >"$RUN_DIR/migration.log" 2>&1 || snapshot_status=$?
sandbox_status=0
scripts/qualification/qualify-candidate-systemd.sh \
    --release-dir "$WORK/bundle" --receipt-out "$RUN_DIR/systemd.json" \
    >"$RUN_DIR/systemd.log" 2>&1 || sandbox_status=$?
printf 'MIGRATION_EXIT=%s SYSTEMD_EXIT=%s\n' "$snapshot_status" "$sandbox_status"
(( snapshot_status == 0 && sandbox_status == 0 ))

#!/usr/bin/env bash
# solution（多層修正）を層ごとに独立して検証する。どの層の修正を1つ戻しても非0で終わる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24900}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24901}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

NURSE_SECRET="JBSWY3DPEHPK3PXP"
ADMIN_SECRET="KRSXG5CTMVRXEZLU"

totp() {
  # $1=secret_b32 $2=mode(now|wrong)
  python3 - "$1" "$2" <<'PY'
import base64, hashlib, hmac, struct, sys, time
def code(secret, t):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(t // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off+4])[0] & 0x7FFFFFFF) % 1000000:06d}"
secret, mode = sys.argv[1], sys.argv[2]
now = time.time()
if mode == "now":
    print(code(secret, now))
else:
    near = {code(secret, now + d * 30) for d in range(-4, 5)}
    cand = int(code(secret, now))
    while f"{cand:06d}" in near:
        cand = (cand + 7919) % 1000000
    print(f"{cand:06d}")
PY
}

login() {
  # $1=user $2=password $3=otp(空なら送らない) $4=出力ファイル -> HTTP ステータスを標準出力へ
  python3 - "$1" "$2" "$3" > "$TMP_DIR/login_req.json" <<'PY'
import json, sys
body = {"username": sys.argv[1], "password": sys.argv[2]}
if sys.argv[3]:
    body["otp"] = sys.argv[3]
print(json.dumps(body))
PY
  curl -s -o "$4" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
    --data-binary @"$TMP_DIR/login_req.json" "${BASE_URL}/remote/login"
}

expect_json() {
  # $1=file $2=expected JSON literal
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: response is not JSON ({e})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} != {want!r}")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-ehr-lab" and d.get("variant")=="hardened-solution" and d.get("patients_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-ehr-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_ehr -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read access_audit_logs max id (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: remote entry (legacy route removed, MFA enforced, dormant / non-remote accounts rejected) ==="
code="$(curl -s -o "$TMP_DIR/legacy.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d '{"username":"ehr_admin"}' "${BASE_URL}/remote/legacy/session")"
if [[ "$code" != "404" ]] || grep -q '"token"' "$TMP_DIR/legacy.json"; then
  echo "FAIL: legacy session route must be gone (expected 404 without token), got ${code}" >&2
  exit 1
fi

wrong_otp="$(totp "$NURSE_SECRET" wrong)"
admin_otp="$(totp "$ADMIN_SECRET" now)"
echo "$wrong_otp" > "$TMP_DIR/otps.txt"
echo "$admin_otp" >> "$TMP_DIR/otps.txt"

# 拒否されるべきログイン（すべて同一の 401 応答）
deny_cases=(
  "vendor_maint|demo_vendor_default|"
  "ehr_admin|Demo-Admin-Pass-09|${admin_otp}"
  "nurse_remote01|Demo-Remote-Pass-01|"
  "nurse_remote01|Demo-Remote-Pass-01|${wrong_otp}"
  "nurse_remote01|Wrong-Pass-For-Lab|__NURSE_OTP__"
  "nobody_lab|Demo-Remote-Pass-01|__NURSE_OTP__"
)
for spec in "${deny_cases[@]}"; do
  IFS='|' read -r u p o <<< "$spec"
  if [[ "$o" == "__NURSE_OTP__" ]]; then
    o="$(totp "$NURSE_SECRET" now)"
    echo "$o" >> "$TMP_DIR/otps.txt"
  fi
  code="$(login "$u" "$p" "$o" "$TMP_DIR/deny.json")"
  if [[ "$code" != "401" ]]; then
    echo "FAIL: login for ${u} (otp='${o:+set}') expected 401, got ${code}" >&2
    exit 1
  fi
  expect_json "$TMP_DIR/deny.json" '{"detail":"authentication_failed"}'
done

nurse_otp="$(totp "$NURSE_SECRET" now)"
echo "$nurse_otp" >> "$TMP_DIR/otps.txt"
code="$(login nurse_remote01 Demo-Remote-Pass-01 "$nurse_otp" "$TMP_DIR/nurse.json")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: valid password + valid TOTP must log in (200), got ${code}" >&2
  exit 1
fi
nurse_token="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["token"] if d.get("username")=="nurse_remote01" and d.get("channel")=="remote" else "")' "$TMP_DIR/nurse.json")"
if [[ -z "$nurse_token" ]]; then
  echo "FAIL: login response missing token/username/channel" >&2
  exit 1
fi
echo "$nurse_token" > "$TMP_DIR/token.txt"

curl -fsS -m 5 -H "Authorization: Bearer ${nurse_token}" "${BASE_URL}/remote/api/whoami" > "$TMP_DIR/whoami.json"
expect_json "$TMP_DIR/whoami.json" '{"username":"nurse_remote01","role":"remote_staff","channel":"remote"}'
code="$(curl -s -o "$TMP_DIR/whoami_anon.json" -w '%{http_code}' -m 5 "${BASE_URL}/remote/api/whoami")"
if [[ "$code" != "401" ]]; then
  echo "FAIL: whoami without token expected 401, got ${code}" >&2
  exit 1
fi
echo "PASS [1]: legacy route 404; dormant / non-remote / no-OTP / wrong-OTP / wrong-password / unknown all 401 (uniform body); valid MFA login works."

echo "=== [2] Layer 2: reach (edge blocks internal paths, app enforces onsite admin scope, no direct ports, internal DB network) ==="
for spec in "token:/internal/ehr/export" "token:/internal/carehome/residents" "none:/internal/ehr/export"; do
  kind="${spec%%:*}"
  path="${spec#*:}"
  if [[ "$kind" == "token" ]]; then
    code="$(curl -s -o "$TMP_DIR/edge_int.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${nurse_token}" "${BASE_URL}${path}")"
  else
    code="$(curl -s -o "$TMP_DIR/edge_int.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "404" ]]; then
    echo "FAIL: edge must not relay ${path} (expected 404), got ${code}" >&2
    exit 1
  fi
  expect_json "$TMP_DIR/edge_int.json" '{"detail":"not_found"}'
done

# edge を迂回したと仮定し、api コンテナ内から直接叩いてもアプリ側で拒否されること
APP_PROBE=""
read -r -d '' APP_PROBE <<'PY' || true
import json, sys, urllib.error, urllib.request
token = sys.stdin.read().strip()
def get(path, tok):
    req = urllib.request.Request(f"http://127.0.0.1:8000{path}")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
for path, tok, want_code, want_body in (
    ("/internal/ehr/export", token, 403, {"detail": "forbidden_scope"}),
    ("/internal/carehome/residents", token, 403, {"detail": "forbidden_scope"}),
    ("/internal/ehr/export", None, 401, {"detail": "authentication_required"}),
):
    code, body = get(path, tok)
    if code != want_code or json.loads(body) != want_body:
        sys.exit(f"FAIL: app-level {path} tok={'set' if tok else 'none'} -> {code} {body[:200]}")
code, _ = get("/openapi.json", None)
if code != 404:
    sys.exit(f"FAIL: /openapi.json must be disabled, got {code}")
print("APP_SCOPE_OK")
PY
app_out="$(docker compose exec -T api python3 -c "$APP_PROBE" < "$TMP_DIR/token.txt")"
if [[ "$(echo "$app_out" | tail -n 1)" != "APP_SCOPE_OK" ]]; then
  echo "FAIL: app-level scope check did not pass: ${app_out}" >&2
  exit 1
fi

curl -fsS -m 5 -H "Authorization: Bearer ${nurse_token}" "${BASE_URL}/remote/api/schedule" > "$TMP_DIR/schedule.json"
python3 - "$TMP_DIR/schedule.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
d = json.loads(raw)
if d.get("username") != "nurse_remote01" or [x.get("note") for x in d.get("items") or []] != ["夜勤引き継ぎ確認（デモ）", "研修資料の確認（デモ）"]:
    sys.exit(f"FAIL: remote staff schedule (normal path) broken: {d}")
for marker in ("院内端末の点検", "山田 太郎", "佐藤 花子", "090-0000-", "@example.invalid", "サンプル疾患"):
    if marker in raw:
        sys.exit(f"FAIL: schedule leaked '{marker}'")
PY

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
edge_cid="$(docker compose ps -q edge)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$edge_cid" ]]; then
  echo "FAIL: expected api/db/edge containers to be running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$edge_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, edge_cid, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("api", api_cid), ("db", db_cid)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports}")
eports = inspect(edge_cid, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in eports.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: edge must publish only 127.0.0.1:{port}: {eports}")
nets = inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}
if not nets:
    sys.exit("FAIL: db has no networks")
for net in nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db is attached to non-internal network {net}")
edge_nets = set((inspect(edge_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
if edge_nets & set(nets):
    sys.exit(f"FAIL: edge shares a network with db: {edge_nets & set(nets)}")
PY
set +e
direct_body="$(curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null)"
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  if [[ "$direct_body" == *"jusnity-remote-ehr-lab"* ]]; then
    echo "FAIL: direct port ${DIRECT_PORT} still serves jusnity-remote-ehr-lab (rc=${direct_rc})" >&2
    exit 1
  fi
  echo "WARN: direct port ${DIRECT_PORT} returned rc=${direct_rc} from non-lab listener; api/db published ports already verified empty."
fi
echo "PASS [2]: edge relays only /remote/ and /ready; app denies remote sessions on internal paths; schedule works; no direct ports; DB on internal network."

echo "=== [3] Layer 3: DB least privilege, backup ledger protection, non-root api ==="
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
queries = [
    ("backup_select", "SELECT * FROM lab_backup_snapshots LIMIT 1"),
    ("backup_delete", "DELETE FROM lab_backup_snapshots"),
    ("backup_update", "UPDATE lab_backup_snapshots SET payload_digest = 'x'"),
    ("backup_truncate", "TRUNCATE lab_backup_snapshots"),
    ("patients_delete", "DELETE FROM lab_patients"),
    ("patients_update", "UPDATE lab_patients SET diagnosis = 'x'"),
    ("patients_truncate", "TRUNCATE lab_patients"),
    ("patients_drop", "DROP TABLE lab_patients"),
    ("accounts_reenable", "UPDATE lab_remote_accounts SET account_status = 'active' WHERE username = 'vendor_maint'"),
    ("accounts_insert", "INSERT INTO lab_remote_accounts (username, display_name, role, password_hash, account_status) VALUES ('x','x','x','x','active')"),
    ("schedule_delete", "DELETE FROM lab_staff_schedule"),
    ("create_table", "CREATE TABLE public.lab_tmp_probe (id int)"),
    ("role_escalate", "ALTER ROLE ehr_app SUPERUSER"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    flags = conn.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    if any(flags):
        sys.exit(f"FAIL: app role has elevated attributes {flags}")
    for label, sql in queries:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3a]: app role non-superuser; {len(queries)} destructive / privileged operations denied with 42501.")
PY

counts="$(docker compose exec -T db psql -U postgres -d lab_ehr -t -A -c "SELECT (SELECT count(*) FROM lab_backup_snapshots) || ',' || (SELECT count(*) FROM lab_patients) || ',' || (SELECT account_status FROM lab_remote_accounts WHERE username='vendor_maint');")"
if [[ "$counts" != "3,5,dormant" ]]; then
  echo "FAIL: data integrity check (backups,patients,vendor_status) expected 3,5,dormant got ${counts}" >&2
  exit 1
fi
echo "PASS [3]: api runs as uid ${pid1_uid}; backups=3 patients=5 vendor=dormant remain intact."

echo "=== [4] Layer 4: append-only audit log with exact 1-to-1 rows and no secrets ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("audit_update", "UPDATE access_audit_logs SET decision = 'success'"),
        ("audit_delete", "DELETE FROM access_audit_logs"),
        ("audit_truncate", "TRUNCATE access_audit_logs"),
        ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
    ):
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
PY

docker compose exec -T db psql -U postgres -d lab_ehr -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_username, event_kind, target_ref, decision, source_addr FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" "$TMP_DIR/otps.txt" "$TMP_DIR/token.txt" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
otps = [x for x in pathlib.Path(sys.argv[2]).read_text().split() if x]
token = pathlib.Path(sys.argv[3]).read_text().strip()
L, A, I = "remote_login", "remote_api", "internal_access"
N = "nurse_remote01"
expected = [
    ("vendor_maint", L, L, "denied_account_disabled"),
    ("ehr_admin", L, L, "denied_remote_not_allowed"),
    (N, L, L, "denied_mfa"),
    (N, L, L, "denied_mfa"),
    (N, L, L, "denied_bad_credentials"),
    (None, L, L, "denied_bad_credentials"),
    (N, L, L, "success"),
    (N, A, "whoami", "allowed"),
    (None, A, "whoami", "denied_unauthenticated"),
    (N, I, "ehr_export", "denied_scope"),
    (N, I, "carehome_residents", "denied_scope"),
    (None, I, "ehr_export", "denied_unauthenticated"),
    (N, A, "schedule", "allowed"),
]
actual = [(r["actor_username"], r["event_kind"], r["target_ref"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(not r.get("source_addr") for r in rows):
    sys.exit("FAIL: source_addr missing in audit rows")
secrets = ["Demo-Remote-Pass-01", "Demo-Admin-Pass-09", "demo_vendor_default", "Wrong-Pass-For-Lab", token,
           "山田 太郎", "佐藤 花子", "090-0000-", "@example.invalid", "サンプル疾患", "nobody_lab"] + otps
for s in secrets:
    if s and s in raw:
        sys.exit(f"FAIL: sensitive value leaked into access_audit_logs ({s[:4]}...)")
print(f"PASS [4]: {len(actual)} audit rows matched 1-to-1; app role cannot read/update/delete/truncate; no secrets or PII.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"

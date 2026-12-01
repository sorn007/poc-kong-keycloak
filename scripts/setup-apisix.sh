#!/usr/bin/env bash
# APISIX gateway — generate apisix/apisix.yaml จาก template + ขึ้น service (รันซ้ำได้ — idempotent)
# • inject __REALM_PUBLIC_KEY__ (PEM ดึงจาก Admin API — วิธีเดียวกับที่ setup.sh ทำกับ kong.yml)
# • secret ใช้ APISIX env interpolation (${{PARTNER_001_CLIENT_SECRET}}) — ค่ามาจาก compose env ไม่ผ่านไฟล์
# • ไฟล์ generate ถูก gitignore (มี public key ฝังอยู่) — ต้องรัน script นี้ก่อน docker compose up ครั้งแรก
source "$(dirname "$0")/_lib.sh"
require_jq

wait_for "Keycloak discovery" "$ISSUER/.well-known/openid-configuration" 180 || exit 1

ADMIN_TOK="$(curl -s "$KC/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli \
  -d username="$KC_BOOTSTRAP_ADMIN_USERNAME" \
  -d password="$KC_BOOTSTRAP_ADMIN_PASSWORD" | jq -r '.access_token // empty')"
[ -n "$ADMIN_TOK" ] || { check "admin token (master)" "yes" "no"; exit 1; }

PUBLIC_RAW="$(curl -s "$KC/admin/realms/central/keys" \
  -H "Authorization: Bearer $ADMIN_TOK" |
  jq -r '[.keys[] | select(.algorithm == "RS256" and .publicKey != null)][0].publicKey // empty')"
[ -n "$PUBLIC_RAW" ] || { check "public key ของ realm" "yes" "no"; exit 1; }

# KC คืน base64 ดิบหรือ PEM ก็ได้ — ห่อเป็น PEM มาตรฐาน (วิธีเดียวกับ setup.sh)
if [[ "$PUBLIC_RAW" == -----* ]]; then
  PUBLIC_PEM="$PUBLIC_RAW"
else
  KEY_B64="$(mktemp)"
  printf '%s\n' "$PUBLIC_RAW" >"$KEY_B64"
  PUBLIC_PEM="$( { echo '-----BEGIN PUBLIC KEY-----'; fold -w 64 "$KEY_B64"; echo '-----END PUBLIC KEY-----'; } )"
  rm -f "$KEY_B64"
fi

# Docker bind mount ไฟล์ที่ยังไม่มี = สร้าง "directory" แทนไฟล์ (trap บน clone สด / up ก่อน generate)
# ซ่อมให้อัตโนมัติ: ถอด container ออกจาก mount แล้วลบ directory ทิ้ง
if [ -d apisix/apisix.yaml ]; then
  echo "  พบ apisix/apisix.yaml เป็น directory (up ก่อน generate) — ซ่อมให้อัตโนมัติ"
  docker compose rm -sf apisix
  rmdir apisix/apisix.yaml || { echo "  ลบ apisix/apisix.yaml (directory) ไม่สำเร็จ — ตรวจว่าไม่มี process จับอยู่"; exit 1; }
fi
# generate apisix/apisix.yaml: แทน placeholder ทั้งสองใน awk pass เดียว
# ⚠️ secret ห้ามใช้ env interpolation ${{...}} ใน apisix.yaml: nginx ตัด env ของ worker
#    (default env directive) ทำให้ os.getenv อ่านไม่เจอ — inject ลงไฟล์เสมอ (เหมือน kong.yml)
PEM_FILE="$(mktemp)"
printf '%s\n' "$PUBLIC_PEM" >"$PEM_FILE"
awk -v sec="$PARTNER_001_CLIENT_SECRET" -v gwsec="$GATEWAY_SECRET" -v pem10="$(sed 's/^/          /' "$PEM_FILE")" \
  '{ if ($0 ~ /client_secret: __INTROSPECT_CLIENT_SECRET__/) {
       n = index($0, "__INTROSPECT_CLIENT_SECRET__")
       print substr($0, 1, n-1) sec
     } else if ($0 ~ /public_key: __REALM_PUBLIC_KEY__$/) {
       print "        public_key: |"
       print pem10
     } else if ((n = index($0, "__GATEWAY_SECRET__")) > 0) {
       print substr($0, 1, n-1) gwsec substr($0, n + 19)
     } else print }' \
  apisix/apisix.template.yaml > apisix/apisix.yaml
rm -f "$PEM_FILE"

# #END ต้องอยู่ท้ายไฟล์เสมอ — ไม่มี = APISIX โหลด config เปล่าแบบเงียบ ๆ (ไม่ error ชัด)
TAIL="$(tail -1 apisix/apisix.yaml)"
check "apisix.yaml จบด้วย #END" "yes" "$([ "$TAIL" = "#END" ] && echo yes || echo no)"
[ "$TAIL" = "#END" ] || exit 1

docker compose up -d apisix >/dev/null 2>&1
wait_for "APISIX (:9080)" "http://localhost:9080/portal/id" 60 || exit 1

check "apisix.yaml ไม่ถูก git track (generated + ฝัง public key)" "yes" "$(git check-ignore -q apisix/apisix.yaml && echo yes || echo no)"
check "route oidc ปฏิเสธ request ไม่มี token (401)" "401" \
  "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' http://localhost:9080/openapi/oidc/orders)"
check "route portal/id ผ่าน APISIX ได้ (200)" "200" \
  "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' http://localhost:9080/portal/id)"

# test-support: ผูก optional scope orders.read ให้ cis-web — เพื่อ mint token "scope ถูกแต่ aud ผิด"
# สำหรับ check แยก aud ของ openapi-test (precedent: setup-stt.sh ผูก stt-bridge) · idempotent
AUTH="Authorization: Bearer $ADMIN_TOK"
CSID="$(curl -s "$KC/admin/realms/central/clients?clientId=cis-web" -H "$AUTH" | jq -r '.[0].id // empty')"
ORDSID="$(curl -s "$KC/admin/realms/central/client-scopes" -H "$AUTH" | jq -r '.[] | select(.name=="orders.read") | .id' | head -1)"
[ -n "$CSID" ] && [ -n "$ORDSID" ] || { check "ได้ id ของ cis-web/orders.read" "yes" "no"; exit 1; }
HAS="$(curl -s "$KC/admin/realms/central/clients/$CSID/optional-client-scopes" -H "$AUTH" | jq -r --arg s "$ORDSID" '[.[].id] | index($s) != null')"
if [ "$HAS" = "true" ]; then
  check "cis-web มี optional scope orders.read แล้ว (test-support)" "yes" "yes"
else
  CODE="$(curl -s -o /dev/null -w "%{http_code}" -X PUT "$KC/admin/realms/central/clients/$CSID/optional-client-scopes/$ORDSID" -H "$AUTH")"
  check "ผูก optional scope orders.read ให้ cis-web (PUT 204)" "204" "$CODE"
fi

summary

#!/usr/bin/env bash
# Phase 6-7 — Open API ผ่าน gateway (GATEWAY=kong :8000 | apisix :9080)
# jwt plugin (signature+iss ที่ gateway) · key-auth · rate-limiting
# aud/scope ยังถูกตรวจซ้ำที่ Guard ของ service เสมอ (defense in depth)
source "$(dirname "$0")/_lib.sh"
require_jq
echo "gateway: $GATEWAY → $GATEWAY_URL"

if [ "$GATEWAY" = "kong" ]; then
  wait_for "Kong admin" "http://localhost:8001/" 60
else
  wait_for "APISIX" "$GATEWAY_URL/portal/id" 60 || exit 1
fi
wait_for "Keycloak" "$ISSUER/.well-known/openid-configuration" 180
wait_for "Buyer API" "$BUYER/" 60
echo

T_PARTNER="$(cc_token)"
T_CIS="$(pwd_token cis-web cis-user 'openid projects.read' "$CIS_CLIENT_SECRET")"
T_BUYER="$(pwd_token buyer-web buyer-user 'openid orders.read')"

# --- Route หลัก /openapi/buyer (jwt plugin) ---
check "ไม่มี Authorization → jwt ปฏิเสธ 401" "401" "$(code "$GATEWAY_URL/openapi/buyer/orders")"
check "partner token ผ่าน gateway → Buyer /orders 200" "200" "$(code -H "Authorization: Bearer $T_PARTNER" "$GATEWAY_URL/openapi/buyer/orders")"
check "cis token (aud=cis-api) ผ่าน gateway แต่ Buyer Guard ปฏิเสธ 401" "401" "$(code -H "Authorization: Bearer $T_CIS" "$GATEWAY_URL/openapi/buyer/orders")"

# --- Route key-auth /openapi/keyauth ---
check "keyauth: ไม่มี apikey → ปฏิเสธ 401" "401" "$(code "$GATEWAY_URL/openapi/keyauth/orders" -H "Authorization: Bearer $T_BUYER")"
check "keyauth: apikey ถูกต้อง + bearer token → 200" "200" "$(code "$GATEWAY_URL/openapi/keyauth/orders" -H "apikey: partner-001-demo-key" -H "Authorization: Bearer $T_BUYER")"
check "keyauth: apikey ผิด → 401" "401" "$(code "$GATEWAY_URL/openapi/keyauth/orders" -H "apikey: wrong-key" -H "Authorization: Bearer $T_BUYER")"

# --- Route rate-limit /openapi/ratelimit (3 ครั้ง/นาที) ---
R1=$(code -H "Authorization: Bearer $T_BUYER" "$GATEWAY_URL/openapi/ratelimit/orders")
R2=$(code -H "Authorization: Bearer $T_BUYER" "$GATEWAY_URL/openapi/ratelimit/orders")
R3=$(code -H "Authorization: Bearer $T_BUYER" "$GATEWAY_URL/openapi/ratelimit/orders")
R4=$(code -H "Authorization: Bearer $T_BUYER" "$GATEWAY_URL/openapi/ratelimit/orders")
if [ "$R4" = "429" ] || [ "$R3" = "429" ]; then
  check "rate limit ทำงาน (ยิง 4 ครั้งติด → เจอ 429; ได้ $R1,$R2,$R3,$R4)" "yes" "yes"
else
  check "rate limit ทำงาน (ยิง 4 ครั้งติด → เจอ 429)" "yes" "no"
fi

# --- Route custom plugin oidc-central /openapi/oidc ---
# plugin เขียนเอง (kong/custom/kong/plugins/oidc-central): JWKS fetch+cache + ตรวจ
# signature/iss/exp + **บังคับ aud และ scope ที่ gateway** — สิ่งที่ jwt plugin OSS ข้ามไป
OIDC="$GATEWAY_URL/openapi/oidc/orders"
check "oidc-central: ไม่มี token → 401" "401" "$(code "$OIDC")"
check "oidc-central: token ถูกต้อง (aud+scope ครบ) → ผ่านไป service 200" "200" "$(code -H "Authorization: Bearer $T_PARTNER" "$OIDC")"
check "oidc-central: cis token (aud=cis-api) → 403 audience mismatch ที่ gateway" "403" "$(code -H "Authorization: Bearer $T_CIS" "$OIDC")"
check "oidc-central: signature ถูกแก้ → 401" "401" "$(code -H "Authorization: Bearer ${T_PARTNER}x" "$OIDC")"
MSG=$(curl -s -H "Authorization: Bearer $T_CIS" "$OIDC" --max-time 15)
if [ "$GATEWAY" = "kong" ]; then
  # Kong: 403 {"message":"Forbidden: audience mismatch (expected buyer-api)"}
  check "oidc-central: ข้อความระบุ audience mismatch ชัดเจน" "yes" "$(echo "$MSG" | grep -q 'audience mismatch' && echo yes || echo no)"
else
  # APISIX: ตรวจ scope ก่อน aud (design ข้อจำกัด 3) — assert 403 + JSON .error ระบุเหตุผล
  check "oidc (apisix): 403 JSON error ระบุเหตุผล (scope/audience)" "yes" "$(echo "$MSG" | jq -e '.error | test("audience|scopes")' >/dev/null 2>&1 && echo yes || echo no)"
fi

# --- แยก aud ออกจาก scope: token ที่มี orders.read แต่ aud ผิด (cis-web + optional scope จาก setup-apisix.sh) ---
# ต้องผ่าน scope แล้วโดน aud — ไม่งั้นการบังคับ aud ที่ gateway จะไม่ถูกพิสูจน์ (Security Rule 1)
T_CIS_ORDERS="$(pwd_token cis-web cis-user 'openid orders.read' "$CIS_CLIENT_SECRET")"
check "aud แยกจาก scope: token มี orders.read แต่ aud=cis-api → 403" "403" "$(code -H "Authorization: Bearer $T_CIS_ORDERS" "$GATEWAY_URL/openapi/oidc/orders")"
# assertion ซื่อสัตย์: token นี้ต้องมี orders.read จริง (ไม่งั้น 403 ที่ได้อาจมาจาก scope ไม่ใช่ aud)
check "…token มี orders.read จริง (ยืนยันว่า 403 มาจาก aud)" "yes"   "$(jwt_payload "$T_CIS_ORDERS" | jq -e '.scope | split(" ") | index("orders.read") != null' >/dev/null 2>&1 && echo yes || echo no)"
if [ "$GATEWAY" = "kong" ]; then
  check "…Kong: 403 ระบุ audience mismatch" "yes" "$(curl -s -H "Authorization: Bearer $T_CIS_ORDERS" "$GATEWAY_URL/openapi/oidc/orders" --max-time 15 | grep -q 'audience mismatch' && echo yes || echo no)"
else
  check "…APISIX: 403 JSON .error ระบุ audience" "yes" "$(curl -s -H "Authorization: Bearer $T_CIS_ORDERS" "$GATEWAY_URL/openapi/oidc/orders" --max-time 15 | jq -re '.error | test("audience")' >/dev/null 2>&1 && echo yes || echo no)"
fi
# กระจก: token ที่ aud ถูกแต่ไม่มี orders.read → 403 (พิสูจน์ scope-at-gateway แยกจาก aud)
# (scope-at-gateway พิสูจน์โดย cis token ด้านบนที่โดน "required scopes" — buyer-web มี orders.read เป็น default scope จึงสร้าง token ไร้ orders.read ไม่ได้)
# --- Route custom plugin oidc-introspect /openapi/introspect (revoke-aware gateway) ---
# ตรวจผ่าน Keycloak introspection (RFC 7662) — revoke/disable ที่ Keycloak → gateway ปฏิเสธทันที
OIDC_INT="$GATEWAY_URL/openapi/introspect/orders"
check "introspect: ไม่มี token → 401" "401" "$(code "$OIDC_INT")"
check "introspect: token active → ผ่าน 200" "200" "$(code -H "Authorization: Bearer $T_PARTNER" "$OIDC_INT")"

# --- Portal ผ่าน Kong (single entry point demo) ---
check "portal-id ผ่าน gateway ($GATEWAY_URL/portal/id) → 200" "200" "$(code "$GATEWAY_URL/portal/id")"
check "portal-buyer ผ่าน gateway ($GATEWAY_URL/portal/buyer) → 200" "200" "$(code "$GATEWAY_URL/portal/buyer")"
check "portal-cis ผ่าน gateway ($GATEWAY_URL/portal/cis) → 200" "200" "$(code "$GATEWAY_URL/portal/cis")"

# --- Request size limiting (1MB) ---
BIG="$(mktemp)"
head -c 2097152 /dev/zero | tr '\0' 'a' > "$BIG"
check "request-size: payload 2MB → ปฏิเสธ 413" "413" "$(code -X POST -H "Authorization: Bearer $T_BUYER" --data-binary @"$BIG" -H "Content-Type: text/plain" "$GATEWAY_URL/openapi/buyer/orders")"
rm -f "$BIG"

# --- CORS preflight ---
CORS_HEADERS="$(curl -s -i -X OPTIONS -H "Origin: https://partner.example" -H "Access-Control-Request-Method: POST" "$GATEWAY_URL/openapi/buyer/orders" --max-time 15)"
check "cors: preflight OPTIONS → มี Access-Control-Allow-Origin" "yes" "$(echo "$CORS_HEADERS" | grep -qi 'access-control-allow-origin' && echo yes || echo no)"

# --- Prometheus metrics (แยกตาม gateway — ชื่อ endpoint/ชื่อ metric ต่างกัน) ---
if [ "$GATEWAY" = "kong" ]; then
  PROM="$(curl -s "http://localhost:8100/metrics" --max-time 15)"
  check "prometheus: kong_http_requests_total ตรวจสอบได้ (per service/route/status)" "yes" "$(echo "$PROM" | grep -q 'kong_http_requests_total' && echo yes || echo no)"
else
  # metrics ผ่าน public-api route (ปิด enable_export_server — ดู ADR-010; เทียบ Kong :8100)
  PROM="$(curl -s "$GATEWAY_URL/apisix/prometheus/metrics" --max-time 15)"
  check "prometheus (apisix): apisix_ metrics ผ่าน public-api" "yes" "$(echo "$PROM" | grep -q '^apisix_' && echo yes || echo no)"
fi

# --- Introspect revoke path (ท้ายสุด — revoke ทำให้ T_PARTNER ตาย) ---
REV="$(curl -s -o /dev/null -w "%{http_code}" -X POST "$ISSUER/protocol/openid-connect/revoke" -d client_id=partner-001 -d client_secret="$PARTNER_001_CLIENT_SECRET" -d "token=$T_PARTNER" --max-time 15)"
check "introspect: revoke token ที่ Keycloak สำเร็จ" "200" "$REV"
sleep 12
check "introspect: token หลัง revoke → 401 inactive (gateway รู้ทัน)" "401" "$(code -H "Authorization: Bearer $T_PARTNER" "$OIDC_INT")"

# --- Central API Keys (ออกจาก ID Portal ผูก scope) — ใช้กับ Open API / MCP ---
# flow: Bearer ของ buyer-user → POST /apikeys/create (scopes) → key → ยิง /openapi/apikey
# (plugin central-apikey ตรวจ key กับ ID Portal /apikeys/validate แล้วบังคับ scope ตาม method)
UT_USER="$(pwd_token buyer-web buyer-user 'openid')"
AK_CREATE="$(curl -s -X POST "http://localhost:3000/apikeys/create" -H "Authorization: Bearer $UT_USER" -d "name=oitest-reader" -d "scopes=orders.read")"
AK_A="$(echo "$AK_CREATE" | jq -r '.key // empty')"
AK_B="$(curl -s -X POST "http://localhost:3000/apikeys/create" -H "Authorization: Bearer $UT_USER" -d "name=oitest-writer" -d "scopes=orders.read,orders.write" | jq -r '.key // empty')"
check "apikey: สร้างผ่าน ID Portal ได้ 2 ใบ (reader/writer)" "yes" "$([ -n "$AK_A" ] && [ -n "$AK_B" ] && echo yes || echo no)"
check "apikey: key ขึ้นต้น central_ (รูปแบบระบบ)" "yes" "$(echo "$AK_A" | grep -q '^central_' && echo yes || echo no)"
check "apikey (orders.read): GET → 200" "200" "$(code -H "apikey: $AK_A" "$GATEWAY_URL/openapi/apikey/orders")"
check "apikey (orders.read): POST → 403 (ขาด orders.write)" "403" "$(code -X POST -H "apikey: $AK_A" "$GATEWAY_URL/openapi/apikey/orders")"
check "apikey (read+write): POST → 201 ผ่าน scope guard ชั้น service" "201" "$(code -X POST -H "apikey: $AK_B" "$GATEWAY_URL/openapi/apikey/orders")"
check "apikey: ไม่มี key → 401" "401" "$(code "$GATEWAY_URL/openapi/apikey/orders")"
VAL="$(curl -s -X POST "http://localhost:3000/apikeys/validate" -d "key=$AK_A")"
check "apikey: validate endpoint (MCP contract) → active + scopes" "yes" "$(echo "$VAL" | jq -r '.active == true and (.scopes | index("orders.read") != null)' | grep -q true && echo yes || echo no)"
AK_ID="$(echo "$AK_CREATE" | jq -r '.key_id // empty')"
REV_A="$(curl -s -X POST "http://localhost:3000/apikeys/revoke" -H "Authorization: Bearer $UT_USER" -d "id=$AK_ID")"
sleep 17
check "apikey: revoke แล้ว (cache หมด) → 401 ที่ gateway" "401" "$(code -H "apikey: $AK_A" "$GATEWAY_URL/openapi/apikey/orders")"
check "apikey: revoke ตอบสถานะถูกต้อง" "yes" "$(echo "$REV_A" | grep -q '"revoked":true' && echo yes || echo no)"

summary

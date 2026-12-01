# Design — APISIX เป็นทางเลือก gateway คู่กับ Kong (POC Central Identity)

> สถานะ: ร่างรอ approval · เมื่ออนุมัติจะกลายเป็น ADR-010 ตอน implement · ภาษาไทย คงศัพท์เทคนิคอังกฤษ
> พื้นฐาน: spike รันจริง 25/25 checks (2026-11-30, APISIX standalone file-driven บน apache/apisix:latest คู่กับ stack เดิม)

## Intent — ทำไมต้องทำ

Repo นี้เป็น **template สาธารณะ** สำหรับเรื่อง Central Identity ผู้ใช้ template ที่เลือก Kong OSS จะต้องเขียน plugin เองหลายชิ้น (OIDC validation, introspection, Central API Key) เพราะ Kong OSS ไม่มีในตัว ขณะที่ **APISIX OSS มีความสามารถในตัวมากกว่า** — เกณฑ์ตัดสินที่เจ้าของ repo ให้ไว้คือ "APISIX ไม่ค่อยมีข้อจำกัดในเวอร์ชัน OSS"

เป้าหมายจึงไม่ใช่ "ย้าย Kong ไปเป็น APISIX" แต่คือการพิสูจน์ว่า **Identity stack นี้เปลี่ยน gateway ได้** โดยเทียบรายความสามารถว่า: อะไรที่บน Kong ต้องเขียนเอง บน APISIX ได้จากของในตัว (และกลับกัน) — ผลลัพธ์จะกลายเป็นความรู้สำคัญของ template

## Goals

1. APISIX รันใน compose เป็น **gateway ที่สอง** คู่กับ Kong (คนละพอร์ต) ชี้ service เดิม ใช้ Keycloak เดิม
2. ใช้โหมด **standalone file-driven** (ไม่มี etcd, ไม่มี Admin API) — เทียบเท่ากับ Kong DB-less ที่อ่าน `kong.yml`
3. ชุดทดสอบ **ชุดเดียว เลือก gateway ได้** ด้วยตัวแปร `GATEWAY=kong|apisix` — ไม่เขียนชุดใหม่
4. **Central API Key plugin ฝั่ง APISIX** — port ตรรกะจาก Kong ให้ contract ตรงกันทุกอย่าง (validate endpoint + gateway-trust + scope ต่อ method)
5. บันทึกตารางเทียบ "ของในตัว vs เขียนเอง" รายความสามารถ เป็น ADR-010 ตอน implement

## Non-goals (ไม่ทำ)

- ถอด Kong ออก หรือทำ APISIX เป็น default — Kong ยังเป็น default เสมอ
- เพิ่ม etcd / Admin API / dashboard ของ APISIX
- เพิ่มความสามารถใหม่ที่ Kong ทำไม่ได้ เช่น ให้ gateway จัดการหน้า login แทนแอป (openid-connect แบบ authorization code ยังไม่ใช้ — เฉพาะ bearer mode)
- Benchmark ประสิทธิภาพ / เทียบ dashboard / เทียบ HA
- แตะโค้ดฝั่ง services/, packages/, keycloak template — **ต้องไม่มี diff ใต้ services/ และ packages/ เลย**

## Anti-goals (ล้มเหลวถ้าเกิด)

- ชุดทดสอบ Kong เดิมพังเพราะการแชร์ script (ต้องรัน `GATEWAY=kong` ได้ผลเท่าเดิมทุก check)
- Central API Key plugin ฝั่ง APISIX ตรวจ key ด้วยวิธีต่างจาก Kong plugin (ต้องเป็น endpoint เดียวกัน `POST /apikeys/validate` — contract ร่วมกับ MCP)
- secret ใด ๆ hardcode ลง template ของ APISIX (ใช้รูปแบบ placeholder + inject ตอน setup เหมือน kong.yml)

## ข้อจำกัดที่พิสูจน์แล้วจาก spike (ยอมรับตามนี้)

| # | ข้อจำกัด | ทางแก้ที่ตกลง |
| - | ------- | ------------- |
| 1 | `KC_HOSTNAME=localhost` ทำให้ discovery ของ Keycloak ชี้ `localhost:8080` — container ของ APISIX ไปไม่ถึง และ schema ของ plugin `openid-connect` **ไม่มี `jwks_uri` override** | ตรวจลายเซ็นด้วย `public_key` แบบฝัง PEM (สร้างโดย setup script ดึงจาก Admin API เหมือนที่ทำกับ kong.yml) + ตั้ง `claim_validator.issuer.valid_issuers` ชัดเจน → ไม่แตะ discovery เลย · การ rotate key = re-run setup script (เหมือน Kong ปัจจุบัน) |
| 2 | `aud` ของในตัวเทียบได้แค่กับ `client_id` ของ plugin (ไม่มีตัวเลือกเทียบกับชื่อ API โดยตรง) | ใช้เทคนิคตั้ง `client_id: buyer-api` + `match_with_client_id: true` — **พิสูจน์แล้วว่าได้ผล** (403 `{"error":"mismatched audience"}` กับ token `aud=cis-api` โดยไม่เขียน Lua) · เสีย semantic ของ field นิดหน่อย (client_id ไม่ใช่ client จริง) ยอมรับใน POC พร้อมบันทึก · client_secret ที่ schema บังคับ **ไม่ถูกใช้** ใน bearer+public_key path (ใส่ค่า dummy ได้) |
| 3 | plugin ตรวจ **scope ก่อน aud** — cis token จึงโดนข้อความ "required scopes not present" ก่อนข้อความ audience (ต่างจาก Kong ที่บอก "audience mismatch" ก่อน) · body shape ต่างกันด้วย: Kong 403 = `{"message":…}` (resp.lua) ขณะ APISIX = `{"error":…}` | ข้อความไม่ใช่ contract — **check ข้อความแยกตาม gateway** (Kong คง grep "audience mismatch" เพื่อคง diagnosis เดิม · APISIX assert JSON `.error`) — ตรง pattern เดียวกับ metrics check ที่แยกตาม gateway อยู่แล้ว · ห้ามใช้ `jq .error` ร่วมกันทั้งสองฝั่งเพราะจะทำให้ชุด Kong พัง |
| 4 | token_signing_alg จำกัดได้ | ตั้ง `token_signing_alg_values_expected: RS256` ทุก route (ตรงกฎ Algorithm Allowlist ของ repo) |
| 5 | introspection fail-closed | ของในตัว: Keycloak ล่ม/ไม่ตอบ → 503 (ตรงกับ plugin ของ Kong) · cache ตั้ง `introspection_interval: 10` — spike พิสูจน์แล้ว: revoke แล้วยัง 200 ใน cache และ 401 หลังหมด 10 วิ |
| 6 | metrics endpoint เปิดไม่เป็นใน minimal standalone (`public-api` ตอบ 404 แม้เพิ่ม `global_rules` prometheus) | **open item ให้ builder**: ลอง `plugin_metadata` / `config.yaml` ประกาศ `plugins` list ชัดเจน / รูปแบบอื่นของ public-api — ถ้าไม่ได้ภายในเวลาอันควร ให้ตัด check metrics ฝั่ง APISIX พร้อมเหตุผลใน ADR-010 (Kong :8100 ยังใช้ได้) |
| 7 | image tag `apache/apisix:3.18.0` ยังไม่มีบน Docker Hub | pin tag ที่ pull ได้จริง ณ ตอน implement (spike ใช้ `latest` — ตอน implement ให้ pin เป็น tag รุ่นจริง + บันทึกเวอร์ชันใน ADR-010) |

## สถาปัตยกรรมการวาง

```text
Browser / Partner / script
   │
   ├─▶ Kong OSS :8000 (default — เหมือนเดิมทุกอย่าง)   [8001 Admin · 8100 status]
   └─▶ APISIX :9080 (เพิ่มใหม่ · standalone file-driven ไม่มี Admin API)
          │ routes: เดียวกับ Kong ทุกเส้น ยกเว้นไม่มี /openapi/apikey ในช่วงแรก
          │         (มาพร้อม Central API Key plugin ในขั้นเดียวกัน — ดู WP-C)
          ▼
   Buyer :3010 · CIS :3020 · ID Portal :3000   (ไม่แตะเลย)
```

- compose เพิ่ม service `apisix` — mount `apisix/config.yaml` (static) + `apisix/apisix.yaml` (generate จาก template โดย `scripts/setup-apisix.sh` — inject public key + `$PARTNER_001_CLIENT_SECRET`) + โฟลเดอร์ custom plugin
- ทั้งสอง gateway เปิดพร้อมกันได้เสมอ (port ต่างกัน) — ไม่มีโหมดสลับแบบแทนที่พอร์ต 8000

## ไฟล์ที่เพิ่ม / แก้ (ชื่อจริง)

**เพิ่มใหม่:**
- `apisix/config.yaml` — static (node_listen 9080, deployment data_plane + yaml)
- `apisix/apisix.template.yaml` — routes ตามที่ spike พิสูจน์ + placeholder (`__REALM_PUBLIC_KEY__`, `__PARTNER_001_CLIENT_SECRET__`) · จบ `#END` เสมอ
- `apisix/custom/apisix/plugins/central-apikey.lua` — port จาก `kong/custom/kong/plugins/central-apikey.lua` (WP-C)
- `scripts/setup-apisix.sh` — generate `apisix/apisix.yaml` + ตรวจว่า APISIX โหลดและ routes ตอบสนองถูก (รันซ้ำได้)
- `docs/ADR-010-apisix-alternative-gateway.md` — เขียนตอน implement

**แก้:**
- `docker-compose.yml` — service `apisix` (network central-net, port 9080:9080, env PARTNER_001_CLIENT_SECRET, mount 3 จุดแบบ ro)
- `scripts/_lib.sh` — เพิ่ม: `GATEWAY="${GATEWAY:-kong}"` · `GATEWAY_URL="http://localhost:9080"` เมื่อ apisix หรือ `http://localhost:8000` เมื่อ kong (ค่า default ของ `$KONG` คงเดิม)
- `scripts/openapi-test.sh` — เปลี่ยน call ที่ผ่าน proxy จาก `$KONG` → `$GATEWAY_URL` (26 checks ผ่าน proxy จาก 31 — อีก 5 ยิงตรง Keycloak/ID Portal/status listener) · ส่วน Kong-specific คง `$KONG` + ทำเงื่อนไข: `wait_for "Kong admin" :8001` เฉพาะ kong · metrics check ต่างค่าตาม gateway (`kong_http_requests_total` ที่ :8100 vs `apisix_*` ที่ public-api route) · check ข้อความ "audience mismatch" → แยก assertion ตาม gateway (ดูข้อจำกัด 3)
- `scripts/claw-test.sh` — `$KONG` → `$GATEWAY_URL` ในส่วนเรียก orders/preflight (เฉพาะส่วน proxy; ส่วนอื่นไม่แตะ)
- เอกสาร: README §4/§5/§6/§7 (EN+TH) · docs/ARCHITECTURE.md (diagram + ตาราง flow→script) · docs/test-results.md (§2 แถวใหม่ + finding) — CLAUDE.md ไม่แตะ (gateway ไม่ใช่ Token Contract)

## Central API Key plugin ฝั่ง APISIX (WP-C) — contract ต้องตรง Kong plugin

ที่มา: `kong/custom/kong/plugins/central-apikey.lua` (สถาปัตยกรรมใน ADR-005) ปลายทาง validate: `POST http://central-id:3000/apikeys/validate` (form `key=`) → `{active, owner, scopes[]}`

| พฤติกรรม | Kong plugin | APISIX plugin (ต้องเท่ากัน) |
| ------- | ----------- | -------------------------- |
| header | `key_names: "apikey,X-API-Key"` | loop ตาม comma list ด้วย `core.request.header` (config เป็น string เดิม) |
| cache | md5(key) TTL 15s (schema `cache_ttl`) | `core.lrucache` TTL `cache_ttl` (default 15) |
| endpoint ล่ม | **503** fail-closed | **503** ด้วย `core.response.exit(503, ...)` |
| key inactive | 401 | 401 |
| scope ต่อ method | GET/HEAD→read_scope, อื่น→write_scope · ไม่พอ → 403 | เหมือนเดิม (`core.request.get_method`) |
| gateway-trust | เมื่อตั้ง `gateway_secret`: แนบ `X-Gateway-Auth` + `X-Central-Scopes` (comma) + `X-Central-Owner` ให้ upstream | `core.request.set_header` — ห้ามเปลี่ยนชื่อ header |
| secret | ห้าม log key · ห้าม log secret | เหมือนเดิม |

- route ใน `apisix.template.yaml`: `uri: /openapi/apikey/orders` **ไม่มี proxy-rewrite** — APISIX ส่ง path เต็มให้ upstream เหมือน Kong `strip_path: false` (buyer-api มี controller รอ path เต็มอยู่แล้ว: `@Controller('openapi/apikey')` ใน gateway.controller.ts — ถ้า rewrite เป็น `/orders` request apikey-only จะตกไป orders controller ที่ต้องมี Bearer และพังทั้ง 5 checks) + plugins: central-apikey + cors
- สิ่งที่ builder ต้อง verify เอง: availability ของ `resty.http` ใน image (ถ้าไม่มี ใช้ `core.http` ที่ APISIX มีให้) · การ register custom plugin ในโหมดนี้: `extra_lua_path` ใน `config.yaml` ชี้ `/usr/local/custom/?.lua` + block `plugins:` ใน `apisix.yaml` เพิ่ม `- central-apikey` (จำข้อควรระวัง: block `plugins` ใน apisix.yaml **แทนที่** ไม่ merge — spike ไม่ได้ใช้ block นี้และ default list ครอบทุก plugin ที่ต้องใช้แล้ว, ถ้าต้องแตะ block นี้ให้ copy default list ทั้งก้อนมาแล้ว append)

## ตารางเทียบรายความสามารถ (ผลจริงจาก spike + เอกสาร) — จะเป็นหัวใจของ ADR-010

| ความสามารถ | Kong OSS (ตอนนี้) | APISIX OSS (spike) |
| ---------- | ----------------- | ------------------- |
| routing / cors / key-auth / rate limit / จำกัดขนาด body | ในตัว | ในตัว ✓ (413 ผ่าน client-control) |
| JWT signature+iss ที่ gateway (jwt plugin) | ในตัว | ในตัว (openid-connect bearer + valid_issuers) ✓ |
| **aud + scope บังคับที่ gateway** | **เขียนเอง** (oidc-central 169→thin) | **ในตัว** (claim_validator.audience + required_scopes) ✓ — เว้นข้อจำกัดข้อ 2-3 |
| introspection + cache + fail-closed | เขียนเอง (oidc-introspect) | ในตัว (introspection_endpoint + interval) ✓ |
| Central API Key + gateway-trust | เขียนเอง (central-apikey) | เขียนเอง (WP-C) |
| metrics | ในตัว (:8100 status listener) | ⚠️ open item (ข้อจำกัด 6) |
| JWKS live + rotation ที่ gateway | เขียนเอง (kid-miss refetch) | ❌ ไม่มีใน topology นี้ (ข้อจำกัด 1) — public_key inline |
| declarative bug แบบสุ่ม | มี (Kong 3.9 "table index is nil" — workaround explicit id) | ไม่พบใน spike |

## สิ่งที่เหลือให้ builder ตัดสินใจ

- วิธี resolve metrics endpoint (ข้อจำกัด 6) — มี fallback ตัด check ให้แล้ว
- รายละเอียด internal ของ `central-apikey.lua` (โครงสร้าง function, ชื่อ helper) — ให้คงสไตล์ comment ไทยของ repo
- จุดฉีด public key ใน setup-apisix.sh ให้เวลา Keycloak ยังไม่พร้อม → wait_for ก่อนดึง (เหมือน setup.sh)
- การจัดลำดับ check ใน openapi-test.sh เมื่อ GATEWAY=apisix (เช่น revoke/introspect ยังต้องท้ายสุด)

## Verification (เกณฑ์เสร็จ)

1. `bash scripts/setup-apisix.sh` ผ่าน (รันซ้ำได้) — ตรวจว่า generate + APISIX โหลด + route ตอบ
2. `GATEWAY=kong bash scripts/openapi-test.sh` → **31/31 PASS เท่าเดิม** — assertion ภายใน check ปรับได้ตามดีไซน์ แต่พฤติกรรมที่ตรวจต้องเท่าเดิม — หลักฐานว่าไม่ทำชุดเดิมพัง
3. `GATEWAY=apisix bash scripts/openapi-test.sh` → ผ่านครบตามที่ดีไซน์ระบุ (metrics เป็นข้อยกเว้นที่บันทึกเหตุผล) — รวม Central API Key **9 checks** ผ่านบน APISIX (นับจาก script ปัจจุบัน) · builder เพิ่ม check เชิงเทียบได้ถ้าจำเป็น เช่น เคส 503 เมื่อ validate endpoint ล่ม (Kong plugin มีพฤติกรรมนี้แต่ยังไม่มี check)
4. `GATEWAY=apisix bash scripts/claw-test.sh` → ผ่านครบตามข้อตกลง: ให้ **ลองหา config ให้พฤติกรรมเท่า Kong ก่อน** (เช่น ACAO บน 401 — spike ไม่เคยพิสูจน์); check ใดต่างจริงและแก้ไม่ได้ → แยก assertion ตาม gateway + บันทึกเหตุผลใน ADR-010 (pattern เดียวกับ metrics)
5. หลังรัน `setup.sh` + `setup-apisix.sh` แล้ว: `docker compose up -d` แล้วมี **ทั้งสอง gateway รันพร้อมกัน** (เทียบ precedent ของ Kong — ต้องรัน setup ก่อน up ครั้งแรกเสมอ) · `apisix/apisix.yaml` เป็น generated file → **gitignore เหมือน `kong.yml`** (ข้อควรระวังเดียวกัน: mount ไฟล์ที่ยังไม่มีบน clone สด = Docker สร้าง directory แทน — เขียนไว้ใน README §7 เหมือนหมายเหตุของ Kong)
6. `git diff` ต้องไม่มีไฟล์ใต้ `services/` และ `packages/`
7. unit test ของ SDK 3 ตัว + suite อื่นทั้งหมดยังผ่าน (regression)

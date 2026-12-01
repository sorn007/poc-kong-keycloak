# ADR-010 — APISIX เป็นทางเลือก gateway คู่กับ Kong (และสิ่งที่พบเมื่อ port งานจริง)

## บริบท

Repo นี้เป็น template สาธารณะ — ผู้นำไปใช้กับ Kong OSS ต้องเขียน plugin เอง 3 ตัว (oidc-central, oidc-introspect, central-apikey) เพราะ Kong OSS ไม่มีความสามารถเหล่านี้ คำถามจาก reviewer: "APISIX OSS ไม่ค่อยมีข้อจำกัดเรื่องเวอร์ชัน — ใช้เป็นทางเลือกของ gateway ใน POC นี้ได้ไหม"

## ทางเลือก

| | ทางเลือก | ผลดี | ผลเสีย |
| - | ------- | ---- | ------ |
| A | คง Kong ตัวเดียว | เรียบง่าย | template ผูกกับ Kong เพียงทางเดียว · plugin เขียนเอง 3 ตัว |
| B | ย้ายไป APISIX แทนที่ | ใช้ของในตัวมาก | ทิ้งงาน Kong ที่ทำมา · ผู้ใช้เดิมเสียทางเลือก |
| C | **รันคู่กัน (Kong :8000 default · APISIX :9080 ทางเลือก) ชี้ service เดิม** | ผู้ใช้ template เลือกได้ · เทียบรายความสามารถได้จากชุดทดสอบเดียวกัน | compose มี 2 gateway · ต้อง port plugin Central API Key |

## การตัดสินใจ

เลือก **C** — APISIX โหมด **standalone file-driven** (image pin: `apache/apisix:3.21.0-debian` — plugins block เป็น replace-not-merge และ `claim_validator.audience` semantics ผูกกับเวอร์ชัน จึง pin จริง) (`role: data_plane` + `config_provider: yaml` — ไม่มี etcd, ไม่มี Admin API เทียบเท่า Kong DB-less) โดย **ไม่แตะ service/SDK/Keycloak เลย** (ADR-008 ทำให้ service ตรวจ token เอง — gateway จึงสลับได้โดยไม่แตะโค้ดแอป)

### ตารางเทียบ (ผลจาก spike + implement จริง)

| ความสามารถ | Kong OSS | APISIX OSS | หมายเหตุ |
| ---------- | -------- | ---------- | -------- |
| routing / key-auth / rate limit / CORS / จำกัดขนาด body | ในตัว | **ในตัว** | body limit: Kong ต่อ route (`request-size-limiting`) · APISIX `client-control` ✓ ผ่าน (413 ที่ 1MB) |
| JWT signature+iss ที่ gateway | ในตัว (jwt plugin) | ในตัว (openid-connect bearer + valid_issuers) ✓ | |
| **aud + scope บังคับที่ gateway** | **เขียนเอง** (oidc-central) | **ในตัว** (`claim_validator.audience.match_with_client_id` + `required_scopes`) ✓ | แต่ (a) `aud` เทียบได้แค่กับ `client_id` ของ plugin — POC ตั้ง `client_id: buyer-api` (ชื่อ API) แทนชื่อ client จริง (semantic ที่ยอมรับได้ใน bearer-only mode) (b) **ตรวจ scope ก่อน aud** — ข้อความ 403 จึงบอก scope ก่อน |
| introspection + cache + fail-closed | เขียนเอง (oidc-introspect) | ในตัว (`introspection_endpoint` + `introspection_interval`) ✓ — cache 10s, ล่ม → 503 | |
| Central API Key + gateway-trust headers | เขียนเอง (central-apikey) | **เขียนเอง** (port — ไฟล์จริง 116 บรรทัด — contract เดิมทุกพฤติกรรม: validate endpoint/cache 15s/503/401/403/trust headers) | ของเฉพาะ POC — gateway ไหนก็ต้องเขียน |
| JWKS live + kid rotation ที่ gateway | เขียนเอง ✓ | ❌ ไม่ได้ใน topology นี้ | discovery ชี้ `localhost:8080` (KC_HOSTNAME) ซึ่ง container ไปไม่ถึง + schema ไม่มี `jwks_uri` override → ใช้ `public_key` ฝัง (rotation = re-run setup เหมือน Kong) |
| metrics | ในตัว (:8100 status listener) | ✅ ในตัว — เสิร์ฟผ่าน public-api route บน :9080 (สำคัญ: ต้องตั้ง `plugin_attr.prometheus.enable_export_server: false` ใน config.yaml ไม่งั้น public-api ตอบ 404 เพราะ metrics ไปอยู่ที่ export server แยก) — 156 metric lines ยืนยันแล้ว |

**ต้นทุน plugin ที่เขียนเอง:** Kong 3 ตัว (oidc-central ~169, oidc-introspect ~68, central-apikey ~110 บรรทัด + shared lib) · APISIX 1 ตัว (central-apikey ~90 บรรทัด) — **จำนวนลดจาก 3 → 1** และ OIDC ฝั่ง APISIX ได้จากของในตัว

## สิ่งที่พบจริงระหว่าง implement (ประสบการณ์สำคัญสำหรับผู้นำ template ไปใช้)

1. **block `plugins:` (top-level) ใน standalone YAML มี semantics "แทนที่"** ทั้งชุด (ไม่ merge) และ entry ต้องเป็น object (`- name: acl`) ไม่ใช่ string (`- acl` — แบบ Admin API) — ใส่ผิดรูป = ทั้ง block ถูกปฏิเสธเงียบ ๆ แล้ว fallback ไป default set (custom plugin หายโดยไม่ error ตรง route)
2. **รายชื่อ default plugins ดึงจาก log ตอน startup ได้** (`plugin.lua:297: load(): new plugins: {...}`) — แต่ต้อง extract จาก startup ที่ **สมบูรณ์** เท่านั้น: log ยุคที่ config พังมีหาง `context: init_worker_by_lua*` ติดมาเป็น entry ขยะ ทำ YAML พังทุกครั้งที่ startup
3. **`config.yaml` ไม่ถูก hot-reload** (มีแต่ `apisix.yaml` ที่ watch ทุกวินาที) — แก้ `extra_lua_path`/`node_listen` ต้อง **recreate container** การ `up -d` ทับไม่พา config.yaml ใหม่เข้า worker
4. **CORS Allow-Headers ต่างรูปแบบแต่พฤติกรรมเท่ากัน**: Kong ตอบรายการชัด (`Authorization,apikey,Content-Type`) · APISIX ตอบ `*` — จากมุมเบราว์เซอร์ผลเท่ากัน · ACAO บน 401 ทั้งคู่ส่งเหมือนกัน (พิสูจน์แล้ว)
5. **403 body shape ต่างกัน**: Kong `{"message":…}` (ระบุ audience ก่อน) · APISIX `{"error":…}` (ระบุ scope ก่อน) — สาเหตุเดียวกัน (policy ไม่ผ่าน) แต่ check ที่ grep ข้อความตรง ๆ ต้องแยกตาม gateway

## ผลทดสอบ (2026-11-30)

| ชุด | Kong | APISIX |
| --- | ---- | ------ |
| `openapi-test.sh` (34 — รวม 2 checks แยก aud/scope ที่ gateway + 1 scope assertion) | 34/34 | 34/34 (metrics ผ่าน public-api — enable_export_server:false) |
| `claw-test.sh` (43) | 43/43 | 43/43 |
| ชุดอื่น 9 ชุด (ไม่ผ่าน gateway) | 127/127 | ไม่เกี่ยว |
| `setup-apisix.sh` | — | 4/4 (รันซ้ำได้) |

- รวม gateway side: **Kong 216/216 + APISIX 77/77 = 293/293** · unit test SDK 3 ตัว (48+23+auth-go) ผ่าน
- `git diff` ไม่มีไฟล์ใต้ `services/` และ `packages/` — พิสูจน์ว่า gateway สลับได้โดยไม่แตะ service

## ข้อจำกัดที่ยอมรับ / follow-up

- JWKS rotation ฝั่ง APISIX ต้อง re-run setup script (เหมือน Kong ปัจจุบัน) — ถ้าอนาคตเอา KC_HOSTNAME ออก/ใช้ hostname จริง จะกลับไปใช้ `use_jwks` ได้
- ผู้ใช้ template เลือกได้ว่าจะเปิดทั้งสอง gateway หรือแค่ตัวใดตัวหนึ่ง (`docker compose up -d kong apisix`)

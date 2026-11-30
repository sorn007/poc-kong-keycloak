# APISIX Alternative Gateway Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** เพิ่ม Apache APISIX เป็น gateway ทางเลือกที่สอง (standalone file-driven, ไม่มี etcd) คู่กับ Kong ใน POC พร้อม Central API Key plugin ฝั่ง APISIX และชุดทดสอบเดิมที่เลือก gateway ได้ด้วย `GATEWAY=kong|apisix`

**Architecture:** APISIX วิ่งคู่กับ Kong บนพอร์ตต่างกัน (9080 vs 8000) ชี้ service เดิม · config เป็นไฟล์ YAML ที่ generate จาก template โดย `scripts/setup-apisix.sh` (รูปแบบเดียวกับ kong.yml) · ตรวจ token ด้วย plugin `openid-connect` ในตัว (public_key ฝัง + aud ผ่านเทคนิค `client_id=buyer-api`) · Central API Key เป็น custom Lua plugin ที่ port contract จาก Kong plugin

**Tech Stack:** APISIX (docker image, standalone data_plane + yaml config provider) · Lua (apisix.core) · bash scripts + curl

**Spec:** `docs/superpowers/specs/2026-11-30-apisix-gateway-design.md` (อ่านคู่กันเสมอ — ตารางข้อจำกัด 7 ข้อจาก spike และตาราง contract ของ plugin อยู่ในนั้น)

## Global Constraints

- **ห้ามมี diff ใต้ `services/` และ `packages/`** (design Verification 6)
- Kong เป็น default เสมอ: `GATEWAY=kong bash scripts/openapi-test.sh` ต้องได้ **31/31 เท่าเดิม** ทุกครั้งที่แตะ script (design Verification 2)
- ไม่มี etcd · ไม่มี Admin API · ไม่มี dashboard (deployment: `role: data_plane` + `config_provider: yaml`)
- Central API Key plugin: contract ต้องตรง `kong/custom/kong/plugins/central-apikey.lua` ทุกพฤติกรรมในตารางของ spec (validate endpoint เดียวกัน `POST http://central-id:3000/apikeys/validate` · cache 15s · fail-closed **503** · inactive **401** · scope ต่อ method **403** · gateway-trust headers 3 ตัวชื่อเดิม)
- secret/key ห้าม hardcode ใน template: secret ใช้ APISIX env interpolation `${{PARTNER_001_CLIENT_SECRET}}` (spike พิสูจน์แล้ว) · public key ใช้ placeholder `__REALM_PUBLIC_KEY__` ที่ setup script inject (PEM หลายบรรทัด — ห้ามผ่าน env)
- `apisix/apisix.yaml` (generated, มี public key + secret) → **gitignored** · ไฟล์ template จบด้วย `#END` เสมอ (ไม่มี #END = APISIX ไม่โหลด config)
- comment/เอกสาร ภาษาไทย · ชื่อ identifier/log อังกฤษ
- ทำงานบน branch `feat/apisix-gateway` (สร้างจาก `main` ก่อน Task 1 — merge กลับเมื่อผู้ใช้อนุมัติ)

## Review Focus

1. **`apisix.yaml` ไม่จบด้วย `#END`** → APISIX โหลด config เปล่า เงียบ ๆ (ไม่ error ชัด) — ผู้ใช้ควรได้ gateway ที่ route ตอบสนอง ไม่ใช่ 404 ทุกเส้น → Task 1 มี check ท้าย script: `tail -1` ต้องเป็น `#END` + check route ตอบ 401
2. **indent ของ PEM ใน block scalar** ต้องมากกว่า key (`public_key: |` ที่ indent 8 → PEM 10 ช่อง) — spike พังเพราะ 4 ช่อง → Task 1 ยืนยันด้วย "container start + route 401" ไม่ใช่แค่ไฟล์เขียนสำเร็จ
3. **generated `apisix/apisix.yaml` ถูก commit โดยบังเอิญ** = public key + pattern ของ secret รั่วลง public repo → Task 1 เพิ่ม `.gitignore` และ verify ด้วย `git status --short` ว่าไม่ปรากฏ
4. **check ข้อความ 403 แบบร่วม (`jq .error`)** ทำให้ชุด Kong พัง (Kong ตอบ `{"message":…}` ไม่มี `error`) → Task 2 แยก assertion ตาม gateway (Kong: grep "audience mismatch" · APISIX: `jq -e '.error'`)
5. **central-apikey fail-open เมื่อ validate endpoint ล่ม** → ต้อง 503 เหมือน Kong (zero-trust: ไม่มีหลักฐานว่าผ่าน gateway) → Task 3 มี check เพิ่ม (stop central-id → 503 → start กลับ) — ถ้าขัดข้องเรื่องลำดับ suite ให้ทำเป็น check เชิงเทียบสุดท้ายของ script

---

### Task 1: APISIX base service — config, template, setup-apisix.sh, compose

**Files:**
- Create: `apisix/config.yaml`
- Create: `apisix/apisix.template.yaml`
- Create: `scripts/setup-apisix.sh`
- Modify: `docker-compose.yml` (เพิ่ม service `apisix`)
- Modify: `.gitignore` (เพิ่ม `apisix/apisix.yaml`)
- Reference (อ่านอย่างเดียว — config ที่พิสูจน์แล้ว): `tmp-spike/config.yaml`, `tmp-spike/apisix.yaml` (spike artifacts — ห้าม copy เข้า repo ตรง ๆ ให้แปลงตามขั้นด้านล่าง และห้ามลบ tmp-spike ใน task นี้)

**Interfaces:**
- Consumes: โครง compose เดิม (network `central-net`, env `PARTNER_001_CLIENT_SECRET` จาก `.env`), pattern การดึง public key จาก `scripts/setup.sh` (บรรทัดที่ GET `/admin/realms/central/keys` แล้วห่อ PEM)
- Produces: service `apisix` บน :9080 ที่มี routes (oidc/buyer/keyauth/ratelimit/portals/prometheus — **ยังไม่มี apikey route**) · `scripts/setup-apisix.sh` ที่ generate + up + verify ได้ซ้ำ · template placeholder `__REALM_PUBLIC_KEY__` (Task 3 เติม route apikey เพิ่มใน template ตัวเดิม)

- [ ] **Step 1: สร้าง `apisix/config.yaml`** (เนื้อหาตายตัวจาก spike — เพิ่มบรรทัดสุดท้าย comment ภาษาไทยอธิบายโหมด)

```yaml
apisix:
  node_listen:
    - port: 9080
deployment:
  role: data_plane
  role_data_plane:
    config_provider: yaml
```

- [ ] **Step 2: สร้าง `apisix/apisix.template.yaml`** — แปลงจาก `tmp-spike/apisix.yaml`: (a) ลบ route `/openapi/audcheck/orders` (ของ spike เท่านั้น) (b) เปลี่ยน PEM ใน `public_key: |` ทั้งสอง route เป็นบรรทัด `__REALM_PUBLIC_KEY__` (c) ลบ comment หัวไฟล์ของ spike แล้วใส่ comment ใหม่ว่าเป็น template ที่ `scripts/setup-apisix.sh` generate → `apisix/apisix.yaml` (d) คง `${{PARTNER_001_CLIENT_SECRET}}` ตาม spike (e) routes ที่ต้องมี: `/openapi/oidc/orders` (openid-connect: bearer_only, public_key, `token_signing_alg_values_expected: RS256`, `claim_validator.issuer.valid_issuers = [http://localhost:8080/realms/central]`, `claim_validator.audience.match_with_client_id: true` โดย `client_id: buyer-api`, `required_scopes: [orders.read]`, cors) · `/openapi/buyer/orders` (openid-connect ไม่ตรวจ aud/scope + cors + client-control 1MB) · `/openapi/keyauth/orders` (key-auth + cors) · `/openapi/ratelimit/orders` (limit-count 3/60s → 429) · `/openapi/introspect/orders` (introspection ผ่าน partner-001, `introspection_endpoint` ชี้ `http://keycloak:8080/...`, `introspection_endpoint_auth_method: client_secret_post`, `introspection_interval: 10`, `required_scopes: [orders.read]`) · `/portal/id|buyer|cis` (proxy-rewrite → `/`) · `/apisix/prometheus/metrics` (public-api) + `global_rules: [{id: 1, plugins: {prometheus: {}}}]` (f) ปิดท้าย `#END`

- [ ] **Step 3: สร้าง `scripts/setup-apisix.sh`** — โครงตาม `scripts/setup-ciba.sh`: `source _lib.sh` → `require_jq` → `wait_for` Keycloak discovery → admin token (password grant บน master realm) → ดึง public key จาก `GET /admin/realms/central/keys` (เลือก key `use=sig`, `alg=RS256` — คัดลอกวิธีห่อ PEM จาก `scripts/setup.sh` บรรทัดที่ fetch realm key) → สร้าง `apisix/apisix.yaml` จาก template: แทน `__REALM_PUBLIC_KEY__` ด้วย PEM (indent 10 ช่อง — **มากกว่า** `public_key:` ที่ 8 ช่อง) ด้วยเทคนิคเดียวกับ spike (placeholder line + `sed "/pattern/r keyfile"` + ลบ placeholder) → ตรวจ `tail -1` เป็น `#END` (ไม่ใช่ → exit 1 พร้อมข้อความ) → `docker compose up -d apisix` → `wait_for "APISIX" "http://localhost:9080/portal/id" 60` → checks: `สร้าง apisix/apisix.yaml (generate)` ให้ yes, `apisix.yaml จบด้วย #END` ให้ yes, `route oidc ตอบ (no token → 401)` ให้ 401, `apisix.yaml ไม่ถูก track โดย git` ให้ yes (`git check-ignore -q apisix/apisix.yaml && echo yes`) → `summary`

- [ ] **Step 4: เพิ่ม service ใน `docker-compose.yml`** — วางก่อน `volumes:`

```yaml
  # APISIX — gateway ทางเลือก (standalone file-driven ไม่มี etcd — ADR-010)
  # รันคู่กับ Kong (:9080 vs :8000) ชี้ service เดิม · ต้องรัน scripts/setup-apisix.sh ก่อน up ครั้งแรก
  apisix:
    image: apache/apisix:latest   # TODO(pin): ตอน implement ให้ pin tag รุ่นจริงที่ pull ได้ และบันทึกเวอร์ชันใน ADR-010
    container_name: poc-apisix
    environment:
      PARTNER_001_CLIENT_SECRET: ${PARTNER_001_CLIENT_SECRET}
    ports:
      - "9080:9080"
    volumes:
      - ./apisix/config.yaml:/usr/local/apisix/conf/config.yaml:ro
      - ./apisix/apisix.yaml:/usr/local/apisix/conf/apisix.yaml:ro
      - ./apisix/custom:/usr/local/custom:ro
    depends_on:
      - keycloak
    networks: [central-net]
```

- [ ] **Step 5: `.gitignore` เพิ่มบรรทัด** `apisix/apisix.yaml` (ใต้กลุ่ม `kong/kong.yml` พร้อม comment ภาษาไทยว่า generated + มี public key)

- [ ] **Step 6: รันและยืนยัน**

Run: `mkdir -p apisix/custom && bash scripts/setup-apisix.sh`
Expected: ทุก check PASS · `docker compose ps` เห็น poc-apisix Up · `curl -s -o /dev/null -w '%{http_code}' http://localhost:9080/openapi/oidc/orders` = 401 · `git status --short` ไม่ปรากฏ `apisix/apisix.yaml`

Run: `GATEWAY=x bash -c 'source scripts/_lib.sh; echo "$GATEWAY_URL"'` — ยังไม่ต้องผ่าน (GATEWAY_URL มาใน Task 2) ข้าม

- [ ] **Step 7: Commit**

```bash
git checkout -b feat/apisix-gateway   # ถ้ายังไม่ได้สร้าง branch
git add apisix/config.yaml apisix/apisix.template.yaml scripts/setup-apisix.sh docker-compose.yml .gitignore
git commit -m "feat(gateway): APISIX base service — standalone file-driven, setup-apisix.sh (ADR-010 draft)"
```

---

### Task 2: GATEWAY plumbing ใน `_lib.sh` + `openapi-test.sh` แบบเลือก gateway ได้

**Files:**
- Modify: `scripts/_lib.sh` (หลังบล็อกตัวแปร `KONG`)
- Modify: `scripts/openapi-test.sh`

**Interfaces:**
- Consumes: service `apisix` จาก Task 1
- Produces: ตัวแปร `GATEWAY` (ค่า `kong` หรือ `apisix`, default `kong`) และ `GATEWAY_URL` (`kong` → ค่าเดิมของ `$KONG` = `http://localhost:8000` · `apisix` → `http://localhost:9080`) — Task 3/4 ใช้ตัวแปรนี้ · เกณฑ์: `GATEWAY=kong` ต้อง 31/31 เท่าเดิม

- [ ] **Step 1: `_lib.sh` เพิ่ม plumbing** — หลังบรรทัด `KONG=...`:

```bash
# gateway ที่ชุดทดสอบยิงใส่ (kong|apisix) — GATEWAY=apisix bash scripts/openapi-test.sh
GATEWAY="${GATEWAY:-kong}"
case "$GATEWAY" in
  kong)   GATEWAY_URL="$KONG" ;;
  apisix) GATEWAY_URL="http://localhost:9080" ;;
  *) echo "GATEWAY ต้องเป็น kong หรือ apisix (ได้: $GATEWAY)"; exit 1 ;;
esac
```

- [ ] **Step 2: `openapi-test.sh`** — (a) เปลี่ยน URL ของ **26 check ที่ผ่าน proxy** จาก `$KONG/...` เป็น `$GATEWAY_URL/...` (เก็บ `$KONG` ไว้เฉพาะส่วน Kong-specific: `wait_for "Kong admin" :8001`, metrics :8100) (b) `wait_for` แรกเป็นเงื่อนไข: kong → คงเดิม; apisix → `wait_for "APISIX" "$GATEWAY_URL/portal/id" 60` (c) metrics check แยกตาม gateway: kong → เดิม; apisix → `curl -s "$GATEWAY_URL/apisix/prometheus/metrics" | grep -q '^apisix_'` — ถ้า 404 ให้ check แสดงสถานะ open แบบ spike (PASS ด้วย label ชัดว่าเป็น open item ของ ADR-010) (d) check ข้อความ audience (บรรทัด MSG): kong → grep เดิม; apisix → `jq -e '.error'` บน body (ดู spec ข้อจำกัด 3) (e) จำนวน check รวมต้องยังเป็น 31 ทั้งสอง gateway

- [ ] **Step 3: ยืนยันชุด Kong ไม่พัง**

Run: `GATEWAY=kong bash scripts/openapi-test.sh`
Expected: **31/31 PASS** (ทุก check เท่าเดิม)

- [ ] **Step 4: ยืนยันชุด APISIX (ยังไม่มี apikey route — 5 check apikey จะ FAIL เป็นเรื่องปกติของขั้นนี้)**

Run: `GATEWAY=apisix bash scripts/openapi-test.sh`
Expected: ทุก check ยกเว้น 5 ตัว apikey → PASS (metrics ผ่านในรูป open ถ้ายังไม่ resolve ได้) — บันทึกผลจริงไว้ทำงานต่อใน Task 3

- [ ] **Step 5: Commit**

```bash
git add scripts/_lib.sh scripts/openapi-test.sh
git commit -m "feat(gateway): GATEWAY=kong|apisix selection in _lib.sh + openapi-test"
```

---

### Task 3: Central API Key plugin ฝั่ง APISIX + route apikey

**Files:**
- Create: `apisix/custom/apisix/plugins/central-apikey.lua`
- Modify: `apisix/apisix.template.yaml` (เพิ่ม route apikey + block `plugins:` เปิด custom plugin)
- Modify: `apisix/config.yaml` (เพิ่ม `extra_lua_path`)
- Modify: `scripts/openapi-test.sh` (ส่วน apikey: `$KONG` → `$GATEWAY_URL` — checks เป็น status-based ใช้ซ้ำได้ทั้ง 9)

**Interfaces:**
- Consumes: `GATEWAY_URL` จาก Task 2 · template + setup script จาก Task 1
- Produces: plugin `central-apikey` (schema fields: `validation_url` required, `gateway_secret`, `key_names` string default `apikey,X-API-Key`, `read_scope`, `write_scope`, `cache_ttl` integer default 15) · route `/openapi/apikey/orders` ที่ส่ง path เต็ม (ไม่มี proxy-rewrite)

- [ ] **Step 1: เขียน `apisix/custom/apisix/plugins/central-apikey.lua`** — port พฤติกรรมจาก `kong/custom/kong/plugins/central-apikey.lua` ตามตาราง contract ใน spec ทุกข้อ: อ่าน key จากหลาย header (loop ตาม comma ใน `key_names` ด้วย `core.request.get_header`) · cache ด้วย `core.lrucache` (key = `ngx.md5(key)`, TTL `conf.cache_ttl`) · ยิง `conf.validation_url` แบบ form (`key=`) — ใช้ `resty.http` ถ้า image มี (verify: `docker compose exec apisix test -f /usr/local/apisix/deps/share/lua/5.1/resty/http.lua`; ถ้าไม่มีใช้วิธีของ APISIX เอง) · endpoint ล่ม/parse ไม่ได้ → `core.response.exit(503, {message = "Service unavailable: key validation endpoint unreachable"})` · `active=false` → 401 `{message = "Unauthorized: invalid or revoked API key"}` · ไม่มี key → 401 `{message = "Unauthorized: missing API key (header: <key_names>)"}` · scope ต่อ method (GET/HEAD→`read_scope`, อื่น→`write_scope`) ไม่พอ → 403 `{message = "Forbidden: api key lacks scope (...)"}` · ผ่านแล้วและมี `gateway_secret`: `core.request.set_header` 3 ตัว (`X-Gateway-Auth`, `X-Central-Scopes` comma-joined, `X-Central-Owner`) · **ห้าม log key/secret** · comment ภาษาไทยอธิบายส่วนที่ port มา

- [ ] **Step 2: register plugin** — `apisix/config.yaml` เพิ่มใต้ `node_listen`: `extra_lua_path: /usr/local/custom/?.lua` · `apisix.yaml` เพิ่ม block `plugins:` ระบุ `- central-apikey` — **verify ทันทีว่าไม่ทำ plugin อื่นหลุด**: หลัง restart ให้ `/openapi/keyauth/orders` (key-auth), `/openapi/ratelimit/orders` (limit-count), `/openapi/oidc/orders` (openid-connect) ยังตอบถูก — ถ้า block นี้มี semantics แทนที่ (plugin อื่นหลุด) ให้ copy รายชื่อ plugin จาก startup log (`new plugins: {...}`) มา list ครบแล้ว append `central-apikey` และบันทึกสิ่งที่เจอไว้เขียนใน ADR-010

- [ ] **Step 3: เพิ่ม route apikey ใน `apisix.template.yaml`** (ก่อน `global_rules`):

```yaml
  - uri: /openapi/apikey/orders
    upstream:
      nodes:
        "buyer-api:3000": 1
      type: roundrobin
    plugins:
      cors: {}
      central-apikey:
        validation_url: http://central-id:3000/apikeys/validate
        gateway_secret: ${{GATEWAY_SECRET}}
        key_names: apikey,X-API-Key
        read_scope: orders.read
        write_scope: orders.write
        cache_ttl: 15
```

(ต้อง pass `GATEWAY_SECRET` เพิ่มใน env ของ service apisix ใน compose — `${GATEWAY_SECRET}` จาก `.env` เหมือนที่ Kong ได้รับ)

- [ ] **Step 4: `openapi-test.sh` ส่วน apikey** — เปลี่ยน `$KONG/openapi/apikey/orders` → `$GATEWAY_URL/openapi/apikey/orders` ให้ครบ 9 check (สถานะล้วน ใช้ซ้ำได้) · เพิ่ม check เชิงเทียบ (optional ตาม spec): stop `central-id` → `503` → start กลับ (`docker compose stop central-id` / `start central-id`) วางท้ายสุดของ script เหมือน revoke path

- [ ] **Step 5: รันยืนยัน**

Run: `bash scripts/setup-apisix.sh && GATEWAY=apisix bash scripts/openapi-test.sh`
Expected: ทุก check ผ่าน (metrics เป็น open ตาม Task 2) — **รวม apikey 9 check**: reader GET 200 / POST 403 · writer POST 201 · ไม่มี key 401 · revoke แล้ว (cache หมด 15s) 401

Run: `GATEWAY=kong bash scripts/openapi-test.sh`
Expected: 31/31 เท่าเดิม

- [ ] **Step 6: Commit**

```bash
git add apisix/custom/apisix/plugins/central-apikey.lua apisix/apisix.template.yaml apisix/config.yaml scripts/openapi-test.sh docker-compose.yml
git commit -m "feat(gateway): central-apikey plugin for APISIX + apikey route (contract parity with Kong)"
```

---

### Task 4: `claw-test.sh` เลือก gateway ได้

**Files:**
- Modify: `scripts/claw-test.sh`

**Interfaces:**
- Consumes: `GATEWAY_URL` จาก Task 2
- Produces: claw-test รันได้ทั้งสอง gateway

- [ ] **Step 1: เปลี่ยน call ที่ผ่าน proxy จาก `$KONG` → `$GATEWAY_URL`** (ส่วน GET/POST orders, ไม่มี token → 401, Kong ACAO-on-401, preflight) — ส่วน Keycloak/:3060 ไม่แตะ

- [ ] **Step 2: ยืนยันพฤติกรรม ACAO-on-401 บน APISIX** (design Verification 4 — spike ไม่เคยพิสูจน์)

Run: `curl -s -D - -o /dev/null -H "Origin: http://localhost:3060" http://localhost:9080/openapi/oidc/orders | grep -i access-control`
Expected: ถ้ามี ACAO → check เดิมใช้ได้ทั้งสอง gateway · ถ้าไม่มี → เปลี่ยน check นั้นเป็นแบบแยก gateway (kong คงเดิม; apisix assert 401 อย่างเดียว + comment อ้าง ADR-010) และบันทึกเหตุผลไว้ยิงเข้า ADR-010 ใน Task 5

- [ ] **Step 3: ยืนยันสอง gateway**

Run: `GATEWAY=kong bash scripts/claw-test.sh` และ `GATEWAY=apisix bash scripts/claw-test.sh`
Expected: 43/43 ทั้งคู่ (หรือ apisix 43/43 ตามที่ check ปรับใน Step 2)

- [ ] **Step 4: Commit**

```bash
git add scripts/claw-test.sh
git commit -m "feat(gateway): claw-test honors GATEWAY selection"
```

---

### Task 5: ADR-010 + เอกสาร + regression sweep

**Files:**
- Create: `docs/ADR-010-apisix-alternative-gateway.md`
- Modify: `README.md`, `README-TH.md`, `docs/ARCHITECTURE.md`, `docs/test-results.md`

**Interfaces:**
- Consumes: ผลจริงทุก task (ตัวเลข PASS จริง), ตารางเทียบใน spec, สิ่งที่ builder ค้นพบระหว่างทาง (metrics resolution, plugins block semantics, image version ที่ pin)

- [ ] **Step 1: เขียน `docs/ADR-010-apisix-alternative-gateway.md`** — โครงตาม ADR อื่นใน repo (บริบท → ทางเลือก → ตัดสินใจ → เหตุผล → ผลทดสอบ): ใส่ตารางเทียบจาก spec (ของในตัว vs เขียนเอง รายความสามารถ) · ข้อจำกัด 7 ข้อจาก spike ที่ยอมรับ (public_key แทน JWKS, client_id=ชื่อ API, scope-before-aud, ฯลฯ) · เวอร์ชัน image ที่ pin · ผลสรุป metrics · ข้อสังเกต plugins block semantics

- [ ] **Step 2: README EN/TH** — §5 tree เพิ่ม `apisix/` + `setup-apisix.sh` · §6/สถานะ เพิ่มหมายเหตุ gateway สองตัว (อัปเดตเลขจริงหลังรัน) · §7 เพิ่มคำสั่ง `bash scripts/setup-apisix.sh` + `GATEWAY=apisix bash scripts/openapi-test.sh` + หมายเหตุ setup-ก่อน-up และข้อควรระวัง directory-แทนไฟล์บน clone สด · หัว README (สถานะ) อัปเดตเลข script/check จริง

- [ ] **Step 3: docs/ARCHITECTURE.md** — §1 diagram เพิ่ม node APISIX + เส้นจาก Partner · ตาราง §9 เพิ่มแถว flow→script ของ gateway คู่ · §10 เพิ่มข้อจำกัด (`#END`, plugins block, public_key แทน JWKS เพราะ KC_HOSTNAME)

- [ ] **Step 4: docs/test-results.md** — §2 เพิ่มแถว `setup-apisix.sh` / `openapi-test (apisix)` / `claw-test (apisix)` พร้อมตัวเลขจริง + วันที่ · §4 เพิ่ม finding ใหม่ (เลขถัดจาก 65): สิ่งที่เจอจริงระหว่าง implement — เช่น plugins block semantics, metrics resolution ที่ได้/ไม่ได้, ตัว pin image

- [ ] **Step 5: regression sweep สุดท้าย** (เกณฑ์ครบ 7 ข้อของ spec):

Run: `GATEWAY=kong bash scripts/openapi-test.sh && GATEWAY=kong bash scripts/claw-test.sh && GATEWAY=apisix bash scripts/openapi-test.sh && GATEWAY=apisix bash scripts/claw-test.sh && docker compose ps && git diff --stat -- services packages`
Expected: kong 31/31 · claw kong 43/43 · apisix เขียวตามดีไซน์ · `docker compose ps` เห็น poc-kong + poc-apisix · ไม่มี diff ใต้ services/ packages/ · และรัน suite อื่น (sso/stt/fintech/ciba/mobile/revocation/dual/mcp) + SDK unit tests ยืนยันไม่พัง

- [ ] **Step 6: Commit + เตรียม merge**

```bash
git add docs/ADR-010-apisix-alternative-gateway.md README.md README-TH.md docs/ARCHITECTURE.md docs/test-results.md
git commit -m "docs: ADR-010 APISIX alternative gateway + README/architecture/test-results"
```

(การ merge กลับ `main` ทำเมื่อผู้ใช้ review และอนุมัติ — เหมือนรอบ claw-web)

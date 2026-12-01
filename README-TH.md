# POC: Central Identity — Central ID + Keycloak + Kong Gateway

Proof of Concept สำหรับยกระดับ Central ID ให้เป็น **Central Identity Provider** ที่ควบคุม Token, Session และสิทธิ์ของทุกระบบ (Buyer, CIS, Open API) จากจุดเดียว โดยใช้ **Keycloak (Free/Open Source)** เป็น Authorization Server และ **Kong Gateway (OSS)** เป็น API Gateway

> เอกสารอ้างอิงปัญหาเดิม: [rootcase.md](rootcase.md) · 📐 **ภาพรวมสถาปัตยกรรม (Mermaid)**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · 🔎 **วิเคราะห์ SPoF/HA**: [docs/SPoF-ANALYSIS.md](docs/SPoF-ANALYSIS.md) · 🛡️ **ผล audit ซอร์สโค้ด (4 คำถาม)**: [docs/SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) · 🇬🇧 English version (default): [README.md](README.md) · 🌐 UI สลับภาษา EN/ไทย ได้ที่หัวทุกหน้า (หรือ ?lang=en)

---

## 1. ปัญหาที่ต้องแก้ (จาก rootcase.md)

สถานะปัจจุบัน:

```
                 Central ID — session กลาง
                      │
             Login / ยืนยันตัวตน
                      │
          ┌───────────┴───────────┐
        Buyer                    CIS
  access/refresh token     access/refresh token
      ของ Buyer                 ของ CIS
```

- มี SSO อยู่แล้ว: login Buyer → redirect มาที่ Central ID → เปิด CIS แล้ว auto login ได้
- **แต่** แต่ละระบบนำ token ตอน redirect ไป **gen token ใหม่บนระบบของตัวเอง** access/refresh token เกิดแยกกัน
- เมื่อ session ของ Central ID หมดอายุ → ต้อง login ใหม่ แต่ระบบอื่น **ยังทำงานต่อได้** จาก token ของตัวเอง → session ไม่สัมพันธ์กัน
- ต้องการทำ **Open API + API key** ให้ Partner แต่ไม่มีข้อตกลงกลางว่า "ใครออก credential และแต่ละ API ตรวจ credential นั้นอย่างไร"

## 2. เป้าหมายของ POC

| # | โจทย์ | ผลลัพธ์ที่ต้องพิสูจน์ |
| - | ----- | --------------------- |
| 1 | SSO จริงระหว่างระบบ | Login ผ่าน Keycloak ครั้งเดียว → Buyer และ CIS auto login ด้วย session กลางเดียว |
| 2 | Central Token | Buyer/CIS **ตรวจ token กลางผ่าน JWKS** แทนการออก token เอง (มี Dual Validation รองรับ token เดิมช่วง migration) |
| 3 | Session Lifecycle สัมพันธ์กัน | Logout / Disable user ที่ Keycloak → ทุกระบบปฏิเสธ token ตาม Security SLA |
| 4 | Open API สำหรับ Partner | Partner ได้ `client_id`/`client_secret` → Client Credentials Grant → เรียก API ผ่าน Kong → ตรวจ `aud` + `scope` + Tenant |
| 5 | API Key เทียบกับ OAuth | ทดลอง Kong `key-auth` plugin เทียบกับ OAuth Client Credential เพื่อเลือกใช้งานจริง |
| 6 | Gateway Role ของ Kong | Routing, Rate Limiting, API Protection — ไม่ใช่ตัวแทน SSO |

### Out of Scope ของ POC
- Migration ข้อมูล user จริงทั้งหมด (ใช้ user ทดสอบใน Keycloak)
- Identity Brokering กับ Central ID จริง (POC ใช้ user ใน Keycloak ก่อน — แนบแผน Option A/B ไว้ให้)
- Production hardening ทั้งหมด (HA, Monitoring เชิงลึก, WAF)

## 3. สถาปัตยกรรมเป้าหมายของ POC

```
   ผู้ใช้ (Browser)
      │ OIDC Authorization Code + PKCE
      ▼
┌─────────────────────────────┐
│  Keycloak (Central Identity)│  SSO · Access/Refresh Token · JWKS · Revocation
└──────────┬──────────────────┘
           │ JWT (RS256)
   ┌───────┴────────┐              Partner / External System
   ▼                ▼                      │ client_credentials
 Buyer App       CIS App                   ▼
 (NestJS)        (Go Fiber)        ┌──────────────────┐
 AuthGuard       Auth Middleware   │  Kong Gateway OSS │  Routing · Rate Limit · Key Auth
 (JWKS verify)   (JWKS verify)     └────────┬─────────┘
   │                │                       ▼
 Business        Business            Buyer Open API / CIS Open API
 Authorization   Authorization       (ตรวจ aud + scope + Tenant อีกชั้น)
```

### การแบ่งหน้าที่ (Responsibility)

| Layer | ตรวจอะไร | ผู้รับผิดชอบ |
| ----- | -------- | ------------ |
| Keycloak | ออก Token, Refresh, Revoke, Session, SSO | Central Identity |
| Kong OSS | Routing, Rate Limit, Request Size, Key Auth | API Gateway |
| Authentication (Buyer/CIS) | Signature, `iss`, `aud`, `exp`, `alg` | Guard / Middleware + JWKS |
| API Authorization | `scope` ที่ endpoint ต้องการ | Guard / Middleware |
| Tenant / Resource Authorization | สิทธิ์บริษัท, Order/Project | Business Service ของแต่ละระบบ |

> หลักสำคัญ: **ไม่สร้าง Middleware Service กลาง** ที่ทุก Request ต้อวิ่งไปหา (Latency + Single Point of Failure) — แต่ละ API ตรวจ JWT เองด้วย Public Key จาก JWKS ที่ cache ไว้

## 4. Token Contract (ต้องตกลงร่วมกันก่อน Implement)

JWT Access Token แบบ **RS256** ที่ Keycloak ออกให้:

```json
{
  "iss": "http://localhost:8080/realms/central",
  "sub": "user_123",
  "aud": "buyer-api",
  "client_id": "buyer-web",
  "scope": "orders.read orders.write",
  "principal_type": "user",
  "iat": 1794460000,
  "exp": 1794460900,
  "jti": "token_abc123"
}
```

| Claim | Buyer | CIS | Open API (M2M) | Central ID Portal | Mobile App | Claw Web (SPA) |
| ----- | ----- | --- | -------------- | ----------------- | ---------- | -------------- |
| `iss` | Keycloak realm `central` | เดียวกัน | เดียวกัน | เดียวกัน | เดียวกัน | เดียวกัน |
| `aud` | `buyer-api` | `cis-api` | `buyer-api` / `cis-api` | `central-id` | `buyer-api` | `buyer-api` |
| `sub` | Central User ID | Central User ID | client id ของ Partner | Central User ID | Central User ID | Central User ID |
| `scope` | `orders.*` | `projects.*` | scope ตามที่ผูกไว้กับ client | `openid profile email` | `orders.read` | `orders.*` |
| `principal_type` | `user` | `user` | `service` | `user` | `user` | `user` |

> **Fintech App (Embedded Login)** เป็น confidential client (Direct Grant — **exception pattern** สำหรับแอป first-party ที่ต้องการฟอร์มเอง; brute force realm-wide ล็อกข้ามแอปที่ ID กลาง) — brute force นับรวมทุก client: ผิด 5 ครั้งที่แอปใด → buyer-user ถูกล็อก 30s ทุกแอป
> **STT Session Transfer (ข้ามแอปทุกคู่)** — ต้นทาง (mobile/fintech) สร้าง one-time code ที่ ID Portal (`POST /stt/create` + `dest`) แล้วพา browser ไปจุดรับของปลายทาง `/auth/stt?code=` — ทุกปลายทางตรวจ `aud` ของตัวเองก่อนรับ session; เคส **aud ต่างกัน (→ CIS)** ใช้ **Token Exchange (KC Standard V2)** แลกเป็น token `aud=cis-api` โดย token ต้นทางต้องมี scope `stt-bridge` (เติม cis-web ใน aud) — code ใช้ครั้งเดียว อายุ 60 วิ ผูกปลายทาง — จำลอง Native-to-Web SSO แบบ Auth0 — ดู ADR-004 + ทดสอบ `scripts/stt-test.sh` (ผล §1 ข้อ 19)
> **SSO Ticket ของ ID กลาง** — fintech login สำเร็จจะออกตั๋ว `central_sso` ให้ browser (cookie ของ host localhost — browser ส่งให้ทุก port ใน POC) → **เปิด Buyer/CIS แท็บใหม่ตรง ๆ ก็ SSO เข้าเลย** ไม่ต้องกลับมากดปุ่มที่ fintech — ตั๋ว reusable 30 นาที + broker ต่ออายุ token ใหม่ให้อัตโนมัติ (เก็บ refresh_token ไว้) + **Logout กลาง propagate จริง**: session ปลายทางผูกกับตั๋ว → logout ที่แอปใดก็ได้ (revoke ทุกตั๋ว) → แอปอื่นตายตามตั้งแต่ request ถัดไป — ผล §1 ข้อ 20
> **Central API Keys** — ผู้ใช้ออก API key ผูก scope จากหน้า /apikeys ของ ID Portal (:3000) — key (header `apikey` หรือ `X-API-Key` — รองรับทั้งคู่) ใช้กับ Kong route `/openapi/apikey/*` และ MCP server (ตรวจผ่าน POST /apikeys/validate — contract เดียวกับ Kong plugin) — ดู ADR-005
> **Kong plugins แบบ thin wrapper** — custom plugins ทั้ง 3 (`oidc-central`, `oidc-introspect`, `central-apikey`) ใช้ Lua library กลางร่วมกัน (`kong/lib/central_common/` — cache/HTTP/claims/JWKS/error) · dependency ที่แตะ Kong-internal (`jwt_parser`) ถูก isolate ในไฟล์ lib เดียว — อัปเกรด Kong แก้จุดเดียว — ดู ADR-006
> **กลไก session exchange แกนเดียว** — SSO Ticket (reusable, 30 นาที, renew ได้) และ STT code (one-time, 60 วิ, ผูกปลายทาง) วิ่งบน engine เดียวกัน `ticketcore` (2 policies × 2 store backends: memory/Redis) — ดู ADR-007
> **Guard อยู่ใน SDK กลาง** — service ไม่ถือสำเนา Guard ของตัวเองแล้ว: `@central/auth-nestjs` และ `central/auth-go` เป็น policy การตรวจ token/scope/gateway-trust/ticket ที่เดียว — ดู ADR-008 และ §5
> **Headless App (CIBA)** เป็น confidential client (`oidc.ciba.grant.enabled=true`) — แอปทำหน้า login เอง ไม่ redirect ไป Keycloak เลย (ผู้ใช้ยืนยันผ่านอุปกรณ์ ID :3040) — token มี aud=buyer-api ผ่าน identity-buyer-web ใช้กับ Buyer API เดิมได้ทันที — รายละเอียด: research-headless-auth.md
> **Mobile App** เป็น public client (ไม่มี secret) — บังคับ **PKCE S256** ที่ server, login ผ่าน system browser ตาม RFC 8252 (ไม่ใช้ WebView), refresh token rotation + reuse detection (ขโมย token เก่า → ยกเลิกทั้งตระกูล) — รายละเอียดทดสอบที่ `scripts/mobile-test.sh`
> **Claw Web (SPA + Login SDK)** เป็นแอปแรกที่ทำงานอยู่ในเบราว์เซอร์ทั้งหมด (ไม่มี backend): public client `claw-web` **บังคับ PKCE S256** · ปิด implicit flow และ Direct Grant · token อยู่ในหน่วยความจำเท่านั้น — เข้าสู่ระบบด้วย `@central/login-js` แล้วเรียก Buyer API ผ่าน Kong — ดู ADR-009 และ `scripts/claw-test.sh`

**กฎเหล็ก:** ห้าม CIS ยอมรับ token ที่ `aud` เป็น `buyer-api` เพียงเพราะ signature ถูก — ตรวจ `aud` เสมอ และห้ามตัดสิน user/service จากการมีหรือไม่มี `sub` เพียงอย่างเดียว ให้ใช้ `principal_type`

### Keycloak Endpoints ที่ใช้ใน POC

| Endpoint | URL |
| -------- | --- |
| Issuer | `http://localhost:8080/realms/central` |
| Authorization | `/realms/central/protocol/openid-connect/auth` |
| Token | `/realms/central/protocol/openid-connect/token` |
| JWKS | `/realms/central/protocol/openid-connect/certs` |
| Introspection | `/realms/central/protocol/openid-connect/token/introspect` |
| Revocation | `/realms/central/protocol/openid-connect/revoke` |
| Logout | `/realms/central/protocol/openid-connect/logout` |

## 5. โครงสร้างโปรเจกต์

```
poc-kong-keycloak/
├── README.md                        ← English README (ค่าเริ่มต้นสำหรับ public)
├── README-TH.md                     ← ไฟล์นี้ (Thai)
├── CLAUDE.md                        ← Rule สำหรับการพัฒนาใน repo นี้
├── rootcase.md                      ← บันทึกปัญหาเดิม (ต้นทางของ POC)
├── docker-compose.yml               ← Keycloak + Kong (DB-less) + Postgres + Services
├── .env.example                     ← ตัวอย่างค่า config (copy เป็น .env ก่อนรัน)
├── keycloak/
│   ├── central-realm.template.json  ← Template ของ realm (clients, scopes, users, mappers)
│   └── central-realm.json           ← Generated โดย setup.sh (gitignore)
├── kong/
│   ├── kong.template.yml            ← Template declarative config (services, routes, plugins)
│   ├── kong.yml                     ← Generated โดย setup.sh (ฝัง realm public key + secrets + explicit ids)
│   └── custom/                      ← Custom Kong plugins (Lua) แบบ thin + shared lib:
│                                        kong/lib/central_common/ (cache/http/req/claims/resp/jwks — ADR-006)
│                                        kong/plugins/ · oidc-central · oidc-introspect · central-apikey
├── apisix/                          ← APISIX gateway (ทางเลือกของ Kong, :9080 — ADR-010):
│   ├── apisix.template.yaml         ← template ของ routes — setup-apisix.sh generate เป็น apisix/apisix.yaml (gitignored)
│   ├── config.yaml                  ← standalone file-driven: data_plane + yaml provider (ไม่มี etcd)
│   └── custom/apisix/plugins/       ← central-apikey.lua (port ของ Kong plugin — contract เดียวกัน)
├── packages/                        ← library กลางที่ service ใช้ร่วมกัน (ADR-008):
│   ├── auth-nestjs/                 ← @central/auth-nestjs — Central Auth SDK สำหรับ NestJS
│   │                                  (guards, verifiers, gateway-trust, ticket liveness, API key)
│   ├── auth-go/                     ← central/auth-go — Central Auth SDK สำหรับ Go (+ fibermw สำหรับ Fiber)
│   └── login-js/                    ← @central/login-js — Central Login SDK สำหรับ SPA ในเบราว์เซอร์
│                                      (Authorization Code + PKCE S256, token ในหน่วยความจำ, refresh, logout)
├── services/
│   ├── buyer-api/                   ← Mock Buyer (NestJS): ใช้ @central/auth-nestjs + OIDC/PKCE + MCP server (/mcp)
│   ├── cis-api/                     ← Mock CIS (Go Fiber): ใช้ central/auth-go (Central + Legacy + Dual)
│   └── claw-web/                    ← Claw Web (:3060) — static SPA + nginx, เข้าสู่ระบบด้วย @central/login-js
├── scripts/
│   ├── _lib.sh                      ← Helper ร่วมของ scripts (token, check, summary)
│   ├── setup.sh                     ← (ครั้งแรก) import realm → ดึง public key → สร้าง kong.yml → ขึ้น stack
│   ├── 00-check-env.sh              ← ตรวจว่าเครื่องพร้อมรัน
│   ├── 10-keycloak-smoke.sh         ← Phase 1: ออก token + ตรวจ claims
│   ├── 20-services-smoke.sh         ← Phase 3-4: 401/403 พื้นฐานของ Buyer/CIS
│   ├── sso-test.sh                  ← Phase 5: SSO flow + logout แบบ script
│   ├── openapi-test.sh              ← Phase 6-7 + Kong extensions: jwt/key-auth/rate-limit/cors/size + custom oidc plugins + portal routes
│   ├── revocation-test.sh           ← Phase 8: introspect/revoke/disable
│   ├── dual-validation-test.sh      ← Phase 9: legacy + central + token นอก allowlist
│   ├── setup-claw.sh / claw-test.sh ← SPA (claw-web + Login SDK): ตั้งค่า client + E2E
│   └── setup-apisix.sh              ← gateway ทางเลือก (APISIX :9080) — รันซ้ำได้
└── docs/
    ├── test-results.md              ← บันทึกผลทดสอบแต่ละ Scenario
    ├── migration-plan.md            ← แผน Migration Option A/B สู่ Production
    ├── research-headless-auth.md    ← Research ความเป็นไปได้ Headless Auth (CIBA vs Custom Extension)
    ├── (services เพิ่มเติม: central-id :3000 · headless-demo :3030 · id-device :3040 · fintech-web :3050)
    ├── ADR-001..009                 ← การตัดสินใจสถาปัตยกรรม (IdP / Token Contract / Kong / STT+Token Exchange /
    │                                  Kong gateway evolution / Kong shared lib / ticketcore / Unified Auth SDK /
    │                                  Browser Login SDK)
```

### Central Auth SDK กลาง (`packages/`)

เดิมแต่ละ service ถือสำเนา Guard/Middleware ของตัวเอง จน policy เพี้ยนจากกันโดยไม่รู้ตัว (leeway, การบังคับ `exp`, การเคลียร์ cookie) — ตอนนี้ Authentication อยู่ใน internal package 2 ตัว ตามภาษา (ADR-008):

| ความสามารถ | `@central/auth-nestjs` (Buyer + MCP) | `central/auth-go` (CIS, ID Portal, ID device, Fintech) |
| ---------- | ------------------------------------ | ------------------------------------------------------ |
| Central token: RS256 + allowlist `iss` + `aud` + บังคับมี `exp` | `createAuth()` → guards | `VerifyCentral` + `fibermw` |
| Legacy HS256 + Dual Validation (allowlist ห้าม fallback) | ✅ | ✅ |
| Gateway-trust (`X-Gateway-Auth` เทียบแบบ constant-time) | ✅ gateway controller | ✅ `VerifyGatewayTrust` (ยังไม่มี service Go ใช้) |
| Ticket liveness — propagate logout (default fail-open) | `TicketGuard` | `TicketAlive` |
| Central API Key สำหรับ MCP (ตรวจทุก request, fail-closed) | `ApiKeyVerifier` | — |

Service ระบุเฉพาะ "ตัวตนของตัวเอง" (issuer / audience / JWKS URL + legacy secret — ดู `services/buyer-api/src/central-auth.ts`) · Authorization ระดับ business (tenant, orders/projects) ยังอยู่ที่ service เอง · SDK build ภายใน Docker image (compose `additional_contexts`) ผู้ใช้ไม่ต้องทำ step เพิ่ม · ทุก service log รุ่นของ SDK ตอน startup (`auth-sdk=0.1.0`)

**แก้ SDK:** แก้ที่ `packages/…` → รัน unit test ของมัน (`go test ./...` / `npm test`) → rebuild service ที่เกี่ยว (`docker compose build buyer-api cis-api …`) — ใน POC dependency ชี้ path ใน repo จึงได้ SDK รุ่นล่าสุดทันทีเมื่อ rebuild · ถ้าต้องการให้แต่ละ service pin เวอร์ชันแยกกัน ให้ publish ขึ้น private registry / Go module tag · ถ้ารัน service NestJS บนเครื่องแทน Docker ต้องลบสำเนา SDK ที่ติดตั้งไว้ก่อน (`rm -rf node_modules/@central/auth-nestjs && npm install`) — npm ไม่ refresh dependency แบบ `file:` เมื่อมีแค่ source ของ SDK เปลี่ยน

### Login SDK สำหรับแอปในเบราว์เซอร์ (`@central/login-js`)

`claw-web` เป็นแอปแรกที่ทำงานอยู่ในเบราว์เซอร์ทั้งหมด (static SPA ไม่มี backend) จึงใช้ Guard ฝั่ง server ไม่ได้ — แอปเข้าสู่ระบบด้วย **`@central/login-js`** (ADR-009): OIDC client ที่ไม่มี dependency สร้างบน WebCrypto ล้วน

| สิ่งที่ SDK บังคับ | วิธี |
| --- | --- |
| Authorization Code + PKCE แบบ S256 เท่านั้น | verifier สุ่ม 43 ตัวอักษร — Keycloak ปฏิเสธ `plain` และคำขอที่ไม่มี challenge |
| ผูก response กับคำขอ | `state` + `nonce` สุ่ม — callback ต้องตรงทั้งคู่ และมี `iss` ตรงกับที่กำหนด |
| ตรวจ id_token ก่อนเชื่อ claims ใด ๆ | RS256 เท่านั้น · `kid` จาก JWKS ของ issuer · `iss` / `aud` / `azp` / `exp` / `nonce` / `at_hash` |
| Token ไม่ออกจากหน่วยความจำ | ไม่เขียนลง `localStorage` / `sessionStorage` — reload หน้าจะกู้ session ด้วย silent login (`prompt=none`) |
| Refresh แบบไม่ชนกัน | refresh ทีละครั้งต่อแท็บ · refresh ถูกปฏิเสธ → เคลียร์ session และแจ้ง `signedOut` |
| กัน redirect loop | หยุด redirect อัตโนมัติหลัง OP ตอบ error, หลัง logout, หรือครบ 3 ครั้งใน 30 วินาที |

การใช้งาน: `createLogin({ issuer, clientId, redirectUri })` → `await login.init()` (จัดการ callback / กู้ SSO session เงียบ ๆ) → `login.login()` เมื่อยังไม่ login → `await login.updateToken(20)` ก่อนเรียก API ทุกครั้ง → ใส่ `Authorization: Bearer ${login.getAccessToken()}` (ตัวอย่างโค้ดเต็มอยู่ใน README EN §5)

## 6. ขั้นตอนการทำ POC (Phases)

| Phase | งาน | ผลลัพธ์ | สถานะ |
| ----- | --- | ------- | ----- |
| 1 | Deploy Keycloak (Dev) — realm `central`, clients, test users | ออก token ผ่าน Client Credentials / Authorization Code ได้ | ✅ |
| 2 | Deploy Kong OSS — routes + rate limiting หน้า mock API | Request ผ่าน Kong ถึง Buyer/CIS ได้ | ✅ |
| 3 | Buyer (NestJS) Central AuthGuard — JWKS + `aud=buyer-api` | รับ central token ได้, ปฏิเสธ token ผิด `aud` | ✅ |
| 4 | CIS (Go Fiber) Central Auth Middleware — JWKS + `aud=cis-api` | เหมือน Phase 3 แต่ฝั่ง Go | ✅ |
| 5 | SSO Flow — Authorization Code + PKCE จาก Buyer ไป CIS | Login ครั้งเดียว auto login ทั้งสองระบบ | ✅ |
| 6 | Open API — Client Credentials ผ่าน Kong + Scope enforcement | Partner เรียก Open API สำเร็จ / โดนปฏิเสธเมื่อ scope ไม่พอ | ✅ |
| 7 | API Key เทียบ OAuth — Kong `key-auth` vs client credential | สรุปข้อดีข้อเสียจากการทดลองจริง | ✅ |
| 8 | Revocation & Logout — revoke token, disable user, logout กลาง | ทุกระบบปฏิเสธ token ตาม SLA (ไม่เกิน token lifetime) | ✅ |
| 9 | Dual Validation — legacy token + central token พร้อมกัน | Code เดิมยังทำงานได้ระหว่าง migration | ✅ |
| 10 | สรุปผล + แผน Migration Option A/B | เอกสารเสนอทีม | ✅ |
| 11 | Extension: Headless CIBA (Phase 0 pilot จาก research) + Fintech Embedded Login + Brute Force + STT ข้ามแอป + SSO Ticket (เปิดแท็บใหม่ไม่ login) | `ciba-test.sh` 16/16 · `fintech-test.sh` 5/5 · `stt-test.sh` 42/42 | ✅ |
| 12 | Central API Keys (ออก key ผูก scope จาก ID Portal) + custom Kong plugins (gateway OIDC/introspection) + MCP Server + portal routing + i18n EN/ไทย | `openapi-test.sh` 31/31 · `mcp-test.sh` 12/12 | ✅ |
| 13 | แอปในเบราว์เซอร์ (SPA `claw-web`) + Login SDK (`@central/login-js`): Authorization Code + PKCE S256 ฝั่งเบราว์เซอร์ · token ในหน่วยความจำ · เรียก Buyer API ผ่าน Kong | `setup-claw.sh` 13/13 · `claw-test.sh` 43/43 · browser journey จริง 17/17 | ✅ |

> **สถานะ (2026-11-30):** ทดสอบครบทุก Phase แล้ว — **17 scripts, 293/293 checks PASS จาก 12 test suites บน gateway สองตัว** (216/216 บน Kong :8000 ครบทุกชุด · 77/77 เมื่อชุดที่ผ่าน gateway ยิงซ้ำใส่ APISIX :9080 — เลือกด้วย `GATEWAY=kong|apisix`) (sweep ครบบน store backend **Redis**: smoke/SSO/openapi/MCP/revocation/dual-validation/mobile/CIBA/Fintech/STT v2/SPA — รายละเอียด + สิ่งที่พบที่ [docs/test-results.md](docs/test-results.md)) · **ผล audit ซอร์สโค้ด** ตอบคำถาม reviewer 4 ข้อ (ticket broker/restart, session guard, STT atomic, token exchange): [docs/SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) — gap "restart = kick session ทุกคน" ปิดแล้วด้วย `STORE_BACKEND=redis` (พิสูจน์ด้วย restart test จริง) เหลือเฉพาะ browser demo ด้วยมือ (checklist ใน test-results §3) และเคส Tenant reject เมื่อ tenant ไม่ใช่ hardcoded (⚠️ ดู §1 ข้อ 7)

## 7. วิธีรัน (เมื่อ Scaffold แล้ว)

```bash
# 0) ตั้งค่าครั้งแรก
#    ข้อกำหนด: Docker ที่มี plugin Docker Compose v2 และเปิด BuildKit (default ของ Docker Desktop รุ่นใหม่)
#    ใช้ `docker-compose` v1 ตัวเก่าไม่ได้ — ทุก service build ร่วมกับ SDK กลาง (packages/)
#    ผ่าน compose `additional_contexts` · ตรวจได้ด้วย `bash scripts/00-check-env.sh`
cp .env.example .env          # แก้รหัสผ่าน/secret ตามต้องการ
bash scripts/setup.sh         # import realm → ดึง public key → สร้าง kong.yml → ขึ้น stack ทั้งหมด
bash scripts/00-check-env.sh  # ตรวจว่าเครื่องพร้อม

# ถ้ารัน setup.sh ก่อนหน้านี้แล้ว (มี realm.json + kong.yml อยู่) ใช้แบบสั้นได้:
# docker compose up -d --build

# 2) ทดสอบตาม Phase (รันตามลำดับ)
bash scripts/10-keycloak-smoke.sh       # Phase 1  Keycloak ออก token
bash scripts/20-services-smoke.sh       # Phase 3-4  Buyer/CIS ตรวจ central token
bash scripts/sso-test.sh                # Phase 5  SSO + logout (ผ่าน Identity Brokering)
bash scripts/openapi-test.sh            # Phase 6-7 Kong (jwt/key-auth/rate-limit/cors/size + custom oidc plugins + portal routes + central api keys)
bash scripts/revocation-test.sh         # Phase 8  revoke/disable
bash scripts/dual-validation-test.sh    # Phase 9  legacy + central
bash scripts/mobile-test.sh             # Mobile (public client + PKCE + rotation + anti-theft)
bash scripts/setup-ciba.sh              # Phase 0: ตั้งค่า CIBA policy + client headless-app (idempotent)
bash scripts/ciba-test.sh               # Phase 0: Headless login E2E (CIBA request→approve→token→Buyer 200)
bash scripts/setup-fintech.sh           # Fintech: brute force policy + client fintech-web (idempotent)
bash scripts/fintech-test.sh            # Fintech: login form เอง (Direct Grant exception) + brute force lockout E2E
bash scripts/setup-stt.sh               # STT v2: scope stt-bridge + cis-web confidential + เปิด Token Exchange (idempotent)
bash scripts/stt-test.sh                # STT v2: โอน session ข้ามแอป Buyer/CIS/Fintech + dest binding + Token Exchange
bash scripts/mcp-test.sh                # MCP server (Streamable HTTP): apikey auth + scope-gated tools
bash scripts/setup-claw.sh              # SPA: public client claw-web บังคับ PKCE S256 (idempotent)
bash scripts/setup-apisix.sh            # gateway ทางเลือก: APISIX :9080 (standalone ไม่มี etcd) — idempotent
                                        # หมายเหตุ: หลัง setup.sh APISIX :9080 จะรันด้วย routes ว่าง
                                        # (404 ทุกเส้น) จนกว่า setup-apisix.sh จะเขียน config จริง
GATEWAY=apisix bash scripts/openapi-test.sh   # ยิงชุดเดิมใส่ APISIX (74 checks ฝั่งนี้)
docker compose up -d claw-web           # static SPA ที่ :3060 (build Login SDK ภายใน image)
bash scripts/claw-test.sh               # SPA E2E: PKCE บังคับ, login ผ่าน Central ID, Kong 200/201, refresh, logout
# ตรวจในเบราว์เซอร์จริง (Edge ผ่าน Playwright) — พิสูจน์ว่า SDK ทำงานใต้ CSP ของแอป:
# cd tools/screenshots && set -a && source ../../.env && set +a && node claw.mjs   → 17 checks + screenshots

# Central API Keys — ออก key ผูก scope จาก ID Portal แล้วเรียก Open API
UT=$(curl -s "http://localhost:8080/realms/central/protocol/openid-connect/token" -d grant_type=password -d client_id=buyer-web -d username=buyer-user -d password="$TEST_USER_PASSWORD" -d scope=openid | sed -n 's/.*"access_token":"([^"]*)".*/\1/p')
curl -s -X POST http://localhost:3000/apikeys/create -H "Authorization: Bearer $UT" -d name=demo -d scopes=orders.read
curl -H "apikey: <key>" http://localhost:8000/openapi/apikey/orders   # 200

# Identity Brokering — จำลอง "Central ID จริง" เป็น IdP ต้นทาง (Option B ใน migration-plan)
# ผู้ใช้ login ที่ upstream realm (ธีมเขียว) → realm central (ซ่อนเบื้องหลัง) ออก token ให้แอป
# รันครั้งแรกหรือเมื่ออยาก reset: idempotent (ลบของเดิมสร้างใหม่เสมอ)
bash scripts/setup-brokering.sh

# เช็คสถานะ container
docker compose ps

# Keycloak Admin Console — http://localhost:8080 (admin / ค่าใน .env — ห้าม commit)
# Kong Admin API — curl http://localhost:8001/services

# 3) Demo ด้วยหน้าจอ (จำลอง flow rootcase — 3 แอปจริง)
#    Central ID Portal :3000 (บัญชีกลาง: โปรไฟล์/แอปที่เชื่อมต่อ/session/logout กลาง)
#    Buyer Portal      :3010 (NestJS — Orders)
#    CIS Portal        :3020 (Go Fiber — Projects)
#    Claw Web          :3060 (SPA ในเบราว์เซอร์ — เข้าสู่ระบบด้วย @central/login-js แล้วเรียก Buyer API ผ่าน Kong)
#    เดิน flow: เปิด :3000 → ล็อกอิน (หน้า login ธีม Central ID) → เปิดแอป Buyer/CIS จากหน้า "แอปที่เชื่อมต่อ"
#    → SSO อัตโนมัติไม่ถามรหัสผ่าน → กด "Logout กลาง" ที่แอปใดก็ได้ → ทุกแอปต้อง login ใหม่
#    แถบขั้นตอน flow แสดงบนทุกหน้า + จัดการอุปกรณ์/session ทั้งหมดที่ Account Console (:8080/realms/central/account)

# 4) บันทึกผลทุกครั้งที่ docs/test-results.md และอัปเดตสถานะ Phase ด้านบน
```

## 8. Test Scenarios (Acceptance Criteria ของ POC)

| Test | Expected |
| ---- | -------- |
| ไม่มี Authorization Header | 401 |
| Token หมดอายุ | 401 |
| Signature ไม่ถูกต้อง | 401 |
| Issuer ไม่ตรง | 401 |
| Buyer Token (`aud=buyer-api`) เรียก CIS API | 401 |
| Scope ไม่เพียงพอ | 403 |
| ไม่มีสิทธิ์ Tenant | 403 หรือ 404 |
| JWKS Key Rotation | ตรวจ Token ด้วย Key ใหม่ได้ (ไม่ต้อง deploy ใหม่) |
| Refresh Token ถูก Revoke | ขอ Token ใหม่ไม่ได้ |
| User ถูก Disable ที่ Keycloak | ทุกระบบระงับตาม Security SLA |
| Partner Client ถูก Revoke | ขอ Token ใหม่ไม่ได้ |
| Legacy Token หลัง Cutover | 401 |
| Login Buyer → เปิด CIS | Auto login (SSO session เดียว) |
| Logout ที่ Keycloak | Session ทุกระบบถูกยุติ |
| MCP tools/list ด้วย key read-only | ไม่เห็น `create_order` (กรองตาม scope) |
| MCP tools/call `create_order` ด้วย key read-only | Tool error ระบุ `orders.write` |
| API key ถูก revoke ที่ ID Portal | Kong gateway ปฏิเสธหลัง cache หมด |
| เปิด Portal ผ่าน Kong (`/portal/…`) | Served ผ่าน gateway · SSO cookie (host-wide) ยังใช้ได้ |
| ชุดเดิมยิงใส่ APISIX (`GATEWAY=apisix`) | pass/fail เดิม — assertion แยกเฉพาะ metrics และข้อความ 403 |
| SPA: authorize ไม่มี PKCE (หรือใช้ `plain`) | ถูกปฏิเสธที่ authorization endpoint — ไม่ออก code ไม่เข้าหน้า login |
| SPA เข้าสู่ระบบด้วย `@central/login-js` → เรียก Buyer API ผ่าน Kong | 200 / 201 ด้วย Bearer token ที่แลกในเบราว์เซอร์ (ไม่มี client secret) |

ผลทดสอบทุกข้อบันทึกที่ [docs/test-results.md](docs/test-results.md)

## 9. แผนสู่ Production (สรุปจาก rootcase.md)

### ทางเลือกเชื่อม Central ID กับ Keycloak
- **Option A — Keycloak เป็น IdP หลัก**: ย้าย Authentication ไป Keycloak, Central ID เหลือหน้าที่ User Profile / Business Identity → Migration Impact สูง
- **Option B — Keycloak เป็น Identity Broker**: Keycloak เชื่อม Central ID ผ่าน OIDC/SAML, Central ID ยังเป็นระบบ Login เดิม → รักษา Login Experience เดิม, ต้องออกแบบ Sync Logout/Disable

POC นี้เริ่มจาก user ใน Keycloak ก่อน แล้วประเมิน Option B เป็นลำดับแรกหาก Central ID รองรับ OIDC มาตรฐาน

### Migration ระดับ Middleware (Dual Validation)

| Phase | Middleware Behavior |
| ----- | ------------------- |
| 1 | เพิ่ม Central Token Validator แต่ยังไม่เปิดใช้ |
| 2 | รองรับ Legacy + Central Token |
| 3 | Buyer Login เริ่มรับ Central Token |
| 4 | CIS Login เริ่มรับ Central Token |
| 5 | Open API รับเฉพาะ Central Token |
| 6 | ปิด Legacy Token Validator |

> ข้อควรระวัง: Dual Validation ต้องเลือก Validator จาก **Allowlist ที่กำหนดล่วงหน้า** เท่านั้น — ห้ามเชื่อ `iss`/`kid`/`alg` จาก token ก่อน verify เพื่อป้องกัน Cross-Issuer / Cross-Audience Token Confusion

## 10. สรุปข้อเสนอ (จาก rootcase.md)

- Keycloak แก้ปัญหาหลัก: **Token Issuance, SSO, Session Lifecycle, Revocation**
- Kong แก้ปัญหา: **API Management** หน้า Open API (Routing, Rate Limit, Key Auth) — ไม่ใช่ตัวแก้ SSO
- Kong OSS **ไม่มี OIDC Plugin** (เป็น Enterprise Only) → POC นี้เขียน custom plugin (oidc-central) ตรวจ JWKS + aud + scope ที่ gateway เพิ่ม; การตรวจลึกยังอยู่ที่ Guard/Middleware ของ Buyer/CIS
- สร้าง Shared Contract ให้ชัดก่อนเขียนโค้ด: Claims, JWKS, Expiration/Refresh Policy, Principal Mapping, Logout/Revocation SLA, Legacy Migration

## 11. Central API Keys + MCP Server

**Central API Keys** — ผู้ใช้ออก API key ผูก scope จากหน้า `/apikeys` ของ ID Portal (:3000): เลือก scope (orders.*/projects.*) ได้ตามต้องการ · key แสดงเต็มครั้งเดียว · ยกเลิกได้ทันที (ไม่ต้องแตะ kong.yml)

การใช้งาน (สองทาง — contract เดียวกัน):
1. **Open API ผ่าน Kong**: route `/openapi/apikey/*` ใช้ custom plugin `central-apikey` — ตรวจ key กับ `POST /apikeys/validate` (cache 15s) → บังคับ scope ตาม method (GET→orders.read / POST→orders.write) → ส่งต่อด้วย gateway-trust header
2. **MCP Server**: Buyer เปิด **remote MCP server (Streamable HTTP)** ที่ `:3010/mcp` — ตรวจ key ด้วย validate endpoint เดียวกัน และบังคับ scope ต่อ tool:
   - `whoami` — ไม่ต้องใช้ scope
   - `list_orders` — ต้องมี orders.read
   - `create_order` — ต้องมี orders.write (key ที่ไม่มี → isError พร้อมเหตุผล)

เชื่อมต่อจาก MCP client (Claude Code, Cursor ฯลฯ):
```json
{ "mcpServers": { "central-buyer": { "url": "http://localhost:3010/mcp",
  "headers": { "apikey": "central_<key จาก ID Portal>" } } } }
```

ทดสอบ: `bash scripts/mcp-test.sh` (12 checks) · รายละเอียด: ADR-005 · finding 54/55

## 12. Screenshots

ภาพหน้าจอทั้ง 34 ภาพ (โหมด English) อยู่ที่ [docs/screenshots/](docs/screenshots/) — regenerate ได้ด้วย `tools/screenshots/*.mjs`:

| | |
| --- | --- |
| ![ID Portal landing](docs/screenshots/01-central-id-portal-guest.png) | ![Buyer via SSO](docs/screenshots/07-buyer-portal-dashboard-sso.png) |
| ![Fintech Embedded Login](docs/screenshots/21-fintech-login-form.png) | ![Cross-app SSO ticket](docs/screenshots/29-cis-newtab-sso.png) |
| ![Central API Keys](docs/screenshots/34-apikeys-en.png) | ![ID device approval (CIBA)](docs/screenshots/18-id-device-approval.png) |
| ![Claw Web — dashboard ของ SPA](docs/screenshots/32-claw-dashboard-en.png) | ![Claw Web — เรียก Buyer API ผ่าน Kong](docs/screenshots/33-claw-api-en.png) |

## 13. Troubleshooting (สิ่งที่เจอจริงระหว่างทำ)

| อาการ | สาเหตุ | วิธีแก้ |
| ----- | ------ | ------ |
| port 3000 ถูกใช้ (Windows) | node process ค้าง | `netstat -ano \| findstr :3000` → `taskkill /F /PID <pid>` |
| request ผ่าน Kong ช้า 4-8 วิ | Kong default DNS order ลอง SRV ก่อนแล้วโดน SERVFAIL บน Docker Desktop | ตั้ง `KONG_DNS_ORDER: "A"` ใน compose (ตั้งไว้แล้ว) |
| `docker compose up` ล้มที่ `additional_contexts` / "requires BuildKit" | Compose เก่า (v1 หรือ v2 รุ่นก่อนมี `additional_contexts`) หรือปิด BuildKit — service ต้อง build ร่วมกับ SDK กลางผ่าน build context เพิ่ม | อัปเกรด plugin Docker Compose v2 และเปิด BuildKit (อย่าตั้ง `DOCKER_BUILDKIT=0`) · `bash scripts/00-check-env.sh` บอกข้อที่ขาด |
| Kong start ไม่ขึ้น: `table index is nil` (declarative) | บั๊ก Kong 3.9 กับ config หลาย entity ซ้อน | `setup.sh` ฉีด explicit `id` ทุก entity แล้ว — rerun `bash scripts/setup.sh` |
| `buyer-user` 401 ระหว่างรัน test ซ้ำ ๆ | brute-force protection ล็อกบัญชี (ตามดีไซน์) | ปลดผ่าน Admin API: `DELETE /admin/realms/central/attack-detection/brute-force/users/buyer-user` |
| MCP client ได้ 401 | ไม่มี/ผิด API key header | ส่ง `apikey: central_…` (ออกที่ ID Portal → API Keys) |
| MCP transport ปฏิเสธ request | client ต้องรับทั้งสอง content type | ส่ง `Accept: application/json, text/event-stream` |
| SPA (claw-web) login ไม่จบ แล้ว console ขึ้น `Failed to fetch` ที่ token endpoint | CORS ของเบราว์เซอร์: Keycloak ใส่ CORS header เฉพาะ origin ที่อยู่ใน `webOrigins` ของ client | เพิ่ม origin ของแอปใน **Web Origins** ของ client (`setup-claw.sh` ตั้งให้ `claw-web` แล้ว) |
| SPA ถูกพาไป Keycloak แล้ววนกลับมาไม่รู้จบ | loop guard: หยุด sign-in อัตโนมัติหลัง OP ตอบ error, หลัง logout, หรือครบ 3 ครั้งใน 30 วิ | รอ 60 วิ แล้วกด **เข้าสู่ระบบ** เอง · ดู log ของ Keycloak ว่า OP ตอบ error อะไร |
| SPA ขึ้น "unknown signing key" หลัง login | id_token ถูกเซ็นด้วย `kid` ที่ยังไม่อยู่ใน JWKS | มักเกิดชั่วคราวตอน key rotation — SDK ดึง JWKS ใหม่ให้เอง 1 ครั้ง · ตรวจว่า Keycloak เรียกตัวเองที่ issuer ที่ตั้งไว้ได้ |
| E2E test ล้มหลัง negative test ของ PKCE (verifier ผิด / ใช้ code ซ้ำ) | Keycloak เพิกถอน token ของ session นั้นเมื่อแลก code ไม่สำเร็จ — ตามดีไซน์ | วาง negative test ไว้ **ท้ายสุด** ของ session (แบบ `claw-test.sh`) หรือเปิด session ใหม่ |

## 14. License

เผยแพร่ภายใต้ [MIT License](LICENSE) — ใช้งาน/แก้ไข/นำไปต่อยอดได้ฟรี

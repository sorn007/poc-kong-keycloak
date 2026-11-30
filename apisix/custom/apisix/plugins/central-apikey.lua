-- central-apikey — ตรวจ Central API Key (ผูก scope จาก ID Portal) ฝั่ง APISIX (ADR-010)
-- port ตรรกะจาก Kong plugin (kong/custom/kong/plugins/central-apikey.lua) — contract เดียวกันทุกพฤติกรรม:
--   • อ่าน key จากหลาย header (key_names comma-separated: apikey,X-API-Key)
--   • POST validation_url (form key=…) → {active, owner, scopes} · cache TTL สั้น (default 15s)
--   • endpoint ล่ม/ตอบเพี้ยน → **503 fail-closed** · inactive/revoked → 401 · scope ต่อ method → 403
--   • ผ่านแล้วแนบ gateway-trust headers ให้ upstream (เมื่อตั้ง gateway_secret) — ทับค่าที่ client ปลอมมาเสมอ
--   • ห้าม log key และ secret
local core = require("apisix.core")
local http = require("resty.http")
local lrucache = require("resty.lrucache")

-- cache ต่อ worker: md5(key) → {scopes, owner} — resty.lrucache evict ตาม capacity เอง
local cache = lrucache.new(500)

local plugin_name = "central-apikey"

local schema = {
    type = "object",
    properties = {
        validation_url = { type = "string" },
        gateway_secret = { type = "string" },
        key_names = { type = "string", default = "apikey,X-API-Key" },
        read_scope = { type = "string" },
        write_scope = { type = "string" },
        cache_ttl = { type = "integer", default = 15 },
    },
    required = { "validation_url", "read_scope", "write_scope" },
}

local _M = {
    version = 0.1,
    priority = 2500,
    name = plugin_name,
    schema = schema,
}

-- lookup_key — ถาม ID Portal ว่า key นี้ active ไหม ถือ scope อะไร
-- คืน (scopes, nil, owner) · (nil, "inactive") · (nil, "error")
local function lookup_key(conf, key)
    local httpc = http.new()
    local res, err = httpc:request_uri(conf.validation_url, {
        method = "POST",
        body = "key=" .. ngx.escape_uri(key),
        headers = {
            ["Content-Type"] = "application/x-www-form-urlencoded",
            ["Accept"] = "application/json",
        },
    })
    if not res or res.status ~= 200 then
        core.log.err(plugin_name, ": validation failed: ", err or ("http " .. tostring(res and res.status)))
        return nil, "error"
    end
    local out, derr = core.json.decode(res.body)
    if not out or type(out.active) ~= "boolean" then
        core.log.err(plugin_name, ": validation decode failed: ", derr)
        return nil, "error"
    end
    if not out.active then
        return nil, "inactive"
    end
    return out.scopes or {}, nil, out.owner
end

function _M.access(conf, ctx)
    -- อ่าน key จากหลาย header ตามลำดับ (รองรับ apikey และ X-API-Key)
    local key
    for name in string.gmatch(conf.key_names .. "", "[^,]+") do
        local v = core.request.header(ctx, name)
        if v and v ~= "" then
            key = v
            break
        end
    end
    if not key then
        return core.response.exit(401, { message = "Unauthorized: missing API key (header: " .. tostring(conf.key_names) .. ")" })
    end

    -- cache ต่อ md5(key) — revoke มีผลภายใน cache_ttl (SLA เดียวกับ Kong plugin)
    local h = ngx.md5(key)
    local entry = cache:get(h)
    if not entry then
        local scopes, status, owner = lookup_key(conf, key)
        if status == "error" then
            -- fail-closed: ไม่มีหลักฐานว่าผ่าน gateway ที่ตรวจแล้ว → ไม่ปล่อยผ่าน
            return core.response.exit(503, { message = "Service unavailable: key validation endpoint unreachable" })
        end
        if status == "inactive" or not scopes then
            return core.response.exit(401, { message = "Unauthorized: invalid or revoked API key" })
        end
        entry = { scopes = scopes, owner = owner }
        cache:set(h, entry, conf.cache_ttl)
    end

    -- บังคับ scope ตาม method: GET/HEAD → read_scope, อื่น → write_scope
    local method = core.request.get_method()
    local need = (method == "GET" or method == "HEAD") and conf.read_scope or conf.write_scope
    local has_scope = false
    for _, s in ipairs(entry.scopes) do
        if s == need then
            has_scope = true
            break
        end
    end
    if not has_scope then
        return core.response.exit(403, { message = "Forbidden: api key lacks scope (" .. tostring(need) .. ")" })
    end

    -- gateway-trust: แนบหลักฐาน + scopes/owner ให้ upstream (ทับค่าที่ client ปลอมมาเสมอ)
    if conf.gateway_secret and conf.gateway_secret ~= "" then
        core.request.set_header(ctx, "X-Gateway-Auth", conf.gateway_secret)
        core.request.set_header(ctx, "X-Central-Scopes", table.concat(entry.scopes, ","))
        core.request.set_header(ctx, "X-Central-Owner", tostring(entry.owner or ""))
    end
end

return _M

--
-- ngsild-pep.lua - an APISIX plugin: the NGSI-LD API's access decision in the gateway - the token checked and
-- the ODRL policies decided as coraine's --auth fdsc decides them, by the same C code (libngsildpep.so, LuaJIT
-- FFI). For any NGSI-LD broker behind it.
--
-- Configuration - config.yaml, one per gateway (the C side holds one set of keys and policies per worker):
--
--   plugins: [ ngsild-pep ]
--   plugin_attr:
--     ngsild-pep:
--       lib:  /opts/ngsild/libngsildpep.so
--       log_level: WARN                                  (fdsc.so's own lines, to stdout: ERR, WARN, INFO, VERBOSE)
--       args: [ "--fdscJwks", "/opts/ngsild/jwks.json", "--fdscPolicies", "/opts/ngsild/policies.json",
--               "--fdscIssuer", "http://verifier:3000", "--fdscOrganization", "did:web:provider" ]
--
--       max_body_size: 10485760                          (bytes: a longer body is a 413; default 2147483647)
--
-- args are fdsc.so's own options (doc/authorization.md § 3.1 in coraine); the keys and the policies are files
-- - nothing below the FFI line does network I/O - or fetched by the plugin, in Lua (cosockets, which do not
-- block nginx), and read by fdsc.so as mem:jwks / mem:policies:
--
--       fetch:
--         discovery: http://verifier:3000/services/data-service/.well-known/openid-configuration   (or jwks: <url>)
--         pap:       http://odrl-pap:8080
--         interval:  30
--       args: [ "--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", "...", "--fdscRefresh", "2", ... ]
--
-- (--fdscIssuer is then required: fdsc.so reads no discovery document of its own). A route enables it with
-- "ngsild-pep": {}.
--
-- Per request: the method, the path, the query string, Authorization, x-stripped-path, the body - one FFI call,
-- and one before it for a request with a body, which is read only once its sender is known - and either the request goes on, or the answer is the broker's own: 401 / 403 / 503 with a ProblemDetails
-- (type about:blank) and, for a 401, WWW-Authenticate.
--
-- Copyright 2026 Seamware
-- SPDX-License-Identifier: Apache-2.0
--
local core   = require("apisix.core")
local plugin = require("apisix.plugin")
local ffi    = require("ffi")
local http   = require("resty.http")

local plugin_name = "ngsild-pep"

--
-- Declared once in a worker: APISIX loads the plugin again when its plugins are reloaded, and LuaJIT refuses a struct
-- declared twice - without the plugin, every request would go through undecided
--
if not pcall(ffi.typeof, "NgsildPepVerdict") then
ffi.cdef[[
typedef struct NgsildPepVerdict
{
  int   status;
  char  title[128];
  char  detail[1024];
  char  wwwAuthenticate[512];
} NgsildPepVerdict;

int ngsildPepInit(int argc, const char** argv, char* errorBuf, int errorBufSize);
int ngsildPepAuthenticate(const char* method, const char* path, const char* query, const char* authorization,
                          const char* strippedPath, NgsildPepVerdict* vP);
int ngsildPepDecide(const char* method, const char* path, const char* query, const char* authorization,
                    const char* strippedPath, const char* body, int bodyLen, NgsildPepVerdict* vP);
int ngsildPepContentSet(const char* name, const char* text, int len);
int ngsildPepLogInit(const char* level);
]]
end

local schema = { type = "object", properties = {} }

local attr_schema = {
  type       = "object",
  properties = {
    lib  = { type = "string" },
    args = { type = "array", items = { type = "string" } },
    max_body_size = { type = "integer", minimum = 1, maximum = 2147483647, default = 2147483647 },
    log_level = { type = "string", enum = { "ERR", "WARN", "INFO", "VERBOSE" }, default = "WARN" },
    fetch = {
      type       = "object",
      properties = {
        discovery = { type = "string" },
        jwks      = { type = "string" },
        pap       = { type = "string" },
        interval  = { type = "integer", minimum = 1, default = 30 },
      },
    },
  },
  required   = { "lib", "args" },
}

local _M = {
  version  = 0.1,
  priority = 2600,                                   -- before openid-connect (2599): it decides alone
  name     = plugin_name,
  schema   = schema,
}

local lib                                            -- the C library, once per worker
local verdict                                        -- one result struct per worker, reused: no allocation per request
local initError                                      -- why it could not start - every request is then a 503
local fetchAll                                       -- below
local maxBodySize                                    -- bytes: max_body_size
local stopped = false                                -- APISIX has unloaded this module: its timers fetch no more

function _M.check_schema(conf)
  return core.schema.check(schema, conf)
end

--
-- fetch - the keys (the discovery document's jwks_uri, or jwks) and the policies (every page of the PAP's
-- /policy, as one array) into the C side, as mem:jwks and mem:policies. A fetch that fails keeps what is there
--
local function get(url)
  local c = http.new()
  c:set_timeout(5000)
  local res, err = c:request_uri(url, { method = "GET" })
  if not res then
    return nil, url .. ": " .. tostring(err)
  end
  if res.status ~= 200 then
    return nil, url .. ": " .. res.status
  end
  return res.body
end

local function contentSet(what, name, text)
  if lib.ngsildPepContentSet(name, text, #text) ~= 0 then
    core.log.warn("ngsild-pep: the ", what, ": not taken by the library (", #text, " bytes)")
  end
end

local function fetch(f)
  local jwksUrl = f.jwks
  if f.discovery ~= nil then
    local d, err = get(f.discovery)
    local doc = d and core.json.decode(d)
    if type(doc) ~= "table" or type(doc.jwks_uri) ~= "string" then
      core.log.warn("ngsild-pep: the discovery document: ", err or "no jwks_uri")
    else
      jwksUrl = doc.jwks_uri
    end
  end
  if jwksUrl ~= nil then
    local b, err = get(jwksUrl)
    if b then
      contentSet("keys", "jwks", b)
    else
      core.log.warn("ngsild-pep: the keys: ", err)
    end
  end

  if f.pap ~= nil then
    local pages = {}                                 -- each page's text, without its [ ]: the policies as the PAP has them
    for page = 0, 9999 do
      local b, err = get(f.pap .. "/policy?page=" .. page .. "&pageSize=100")
      local items = b and core.json.decode(b)
      if type(items) ~= "table" or not b:find("^%s*%[") then
        core.log.warn("ngsild-pep: the policies: ", err or "not a JSON array")
        return
      end
      if #items == 0 then
        break
      end
      pages[#pages + 1] = b:match("^%s*%[(.*)%]%s*$")
    end
    local text = "[" .. table.concat(pages, ",") .. "]"
    contentSet("policies", "policies", text)
  end
end

--
-- One fetch at a time: with a verifier or a PAP slower than the interval the next would end first, and the older set
-- then replace the newer one
--
local fetching = false

fetchAll = function(premature, f)
  if premature or stopped or lib == nil or fetching then
    return
  end

  fetching = true
  local ok, err = pcall(fetch, f)
  fetching = false
  if not ok then
    core.log.error("ngsild-pep: the fetch: ", err)
  end
end

--
-- init - in each worker, and again in a new module when APISIX reloads its plugins: the C side, which is the worker's,
-- keeps the options it has, and goes on
--
function _M.init()
  if lib ~= nil then
    return
  end

  local attr = plugin.plugin_attr(plugin_name)
  local ok, err = core.schema.check(attr_schema, attr or {})
  if not ok then
    initError = "plugin_attr ngsild-pep: " .. err
    core.log.error(initError)
    return
  end

  local loaded, l = pcall(ffi.load, attr.lib)
  if not loaded then
    initError = "cannot load " .. attr.lib .. ": " .. tostring(l)
    core.log.error(initError)
    return
  end

  l.ngsildPepLogInit(attr.log_level or "WARN")      -- fdsc.so's own log lines, to the container's log

  local argv = ffi.new("const char*[?]", #attr.args)
  for i, a in ipairs(attr.args) do
    argv[i - 1] = a
  end
  _M.args = attr.args                                -- the strings stay referenced: argv points into them

  local errBuf = ffi.new("char[512]")
  if l.ngsildPepInit(#attr.args, argv, errBuf, 512) ~= 0 then
    local why = ffi.string(errBuf)
    if why ~= "already initialised" then
      initError = "ngsild-pep: " .. why
      core.log.error(initError)
      return
    end
    core.log.warn("ngsild-pep: the plugins are reloaded: the args stay those the worker started with")
  end

  lib         = l
  maxBodySize = attr.max_body_size or 2147483647
  verdict     = ffi.new("NgsildPepVerdict")

  if attr.fetch ~= nil then
    ngx.timer.at(0, fetchAll, attr.fetch)
    ngx.timer.every(attr.fetch.interval or 30, fetchAll, attr.fetch)
  end
  core.log.info("ngsild-pep: fdsc.so's decision in the gateway - ", table.concat(attr.args, " "))
end

--
-- destroy - APISIX unloads the module: a reload, whose new module has timers of its own, or the worker's end
--
function _M.destroy()
  stopped = true
end

--
-- refuse - the answer to a request that is not let through: the verdict's
--
local function refuse(status)
  local title  = ffi.string(verdict.title)
  local detail = ffi.string(verdict.detail)
  if status == 401 then
    core.response.set_header("WWW-Authenticate", ffi.string(verdict.wwwAuthenticate))
  end

  return status, { type = "about:blank", title = title, status = status, detail = (detail ~= "") and detail or title }
end

--
-- access - may the request through
--
function _M.access(conf, ctx)
  if lib == nil then
    return 503, { type = "about:blank", title = "Service Unavailable", status = 503,
                  detail = initError or "ngsild-pep is not initialised" }
  end

  local method = ngx.req.get_method()
  local body   = nil
  local status

  if method ~= "GET" and method ~= "HEAD" and method ~= "DELETE" then
    status = lib.ngsildPepAuthenticate(method, ngx.var.uri, ngx.var.args, ngx.var.http_authorization,
                                       ngx.var.http_x_stripped_path, verdict)
    if status ~= 0 then
      return refuse(status)
    end

    local err
    body, err = core.request.get_body(maxBodySize, ctx)       -- read from the temp file when nginx buffered it there
    if body == nil and err ~= nil then                        -- there is one, and it cannot decide: not let through
      core.log.warn("ngsild-pep: the body: ", err)
      if tostring(err):find("greater than the maximum size", 1, true) then
        return 413, { type = "about:blank", title = "Content Too Large", status = 413, detail = err }
      end
      return 503, { type = "about:blank", title = "Service Unavailable", status = 503, detail = "the request's body cannot be read" }
    end
  end

  status = lib.ngsildPepDecide(method, ngx.var.uri, ngx.var.args, ngx.var.http_authorization,
                               ngx.var.http_x_stripped_path, body, body and #body or 0, verdict)
  if status == 0 then
    return
  end

  return refuse(status)
end

return _M

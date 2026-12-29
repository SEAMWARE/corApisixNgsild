--
-- ngsildPepTest.lua [<text>]... - the plugin (lua/apisix/plugins/ngsild-pep.lua), run by the APISIX image's LuaJIT
-- (make test-lua), and the lines of it that the tests ran; <text>: only the tests with it in their name
--
-- The image's own cjson and jsonschema; APISIX's core, resty.http, ngx and - but for the last tests - the C library
-- are stand-ins that keep what the plugin asked of them. The last tests are with dist/debian-12/libngsildpep.so.
--
-- Copyright 2026 Seamware
-- SPDX-License-Identifier: Apache-2.0
--
package.path  = "/usr/local/apisix/deps/share/lua/5.1/?.lua;" .. package.path
package.cpath = "/usr/local/apisix/deps/lib/lua/5.1/?.so;" .. package.cpath

jit.off()                                            -- compiled code calls no line hook

local cjson      = require("cjson.safe")
local jsonschema = require("jsonschema")
local realFfi    = require("ffi")
local jutil      = require("jit.util")

local PLUGIN = "lua/apisix/plugins/ngsild-pep.lua"
local LIB    = "/pep/dist/debian-12/libngsildpep.so"

cjson.decode_array_with_array_mt(true)               -- as apisix/core/json.lua sets it



--
-- The checks
--
local failures = 0

local function show(v)
  return (type(v) == "string") and string.format("%q", v) or tostring(v)
end

local function check(value, expected, what)
  if value ~= expected then
    failures = failures + 1
    print(string.format("  line %d: %sis %s, not %s", debug.getinfo(2, "l").currentline, what and (what .. " ") or "", show(value), show(expected)))
  end
end

local function checkFind(text, part)
  if not tostring(text):find(part, 1, true) then
    failures = failures + 1
    print(string.format("  line %d: %s has no %s", debug.getinfo(2, "l").currentline, show(text), show(part)))
  end
end



--
-- The stand-ins - w: what the plugin did, and what it is to get
--
local w

--
-- The FFI is LuaJIT's, but for the library: each test loads the plugin again, as APISIX does when it reloads its plugins
--
local ffiFake = setmetatable({ load = function(path) return w.load(path) end }, { __index = realFfi })

local function log(level)
  return function(...)
    local t = { ... }
    for i = 1, select("#", ...) do t[i] = tostring(t[i]) end
    w.log[#w.log + 1] = level .. ": " .. table.concat(t)
  end
end

local core = {
  json     = { decode = function(s) return cjson.decode(s) end, encode = cjson.encode },
  log      = { warn = log("warn"), error = log("error"), info = log("info") },
  schema   = { check = function(schema, conf) return jsonschema.generate_validator(schema)(conf) end },
  request  = { get_body = function(max) w.bodyReads = w.bodyReads + 1; w.maxBody = max; return w.body, w.bodyError end },
  response = { set_header = function(name, value) w.headers[name] = value end },
}

package.preload["apisix.core"]   = function() return core end
package.preload["apisix.plugin"] = function() return { plugin_attr = function(name) return w.attr[name] end } end
package.preload["resty.http"]    = function()
  return {
    new = function()
      return {
        set_timeout = function(_, ms) w.timeout = ms end,
        request_uri = function(_, url, opts)
          w.urls[#w.urls + 1] = opts.method .. " " .. url
          local r = w.web[url]
          if type(r) == "function" then r = r() end
          if r == nil then return nil, "connection refused" end
          if type(r) == "string" then return { status = 200, body = r } end
          return { status = r.status, body = r.body }
        end,
      }
    end,
  }
end

ngx = {
  var   = {},
  req   = { get_method = function() return w.method end },
  timer = {
    at    = function(delay, f, arg) w.timers[#w.timers + 1] = { "at", delay, f, arg } end,
    every = function(delay, f, arg) w.timers[#w.timers + 1] = { "every", delay, f, arg } end,
  },
}

--
-- The C library's stand-in: w.decide is what ngsildPepDecide answers
--
local function fakeLib()
  return {
    ngsildPepLogInit = function(level) w.logLevel = level; return 0 end,
    ngsildPepInit = function(argc, argv, errBuf, errBufSize)
      w.args = {}
      for i = 0, argc - 1 do w.args[i + 1] = realFfi.string(argv[i]) end
      if w.initError then
        realFfi.copy(errBuf, w.initError)
        return -1
      end
      check(errBufSize, 512)
      return 0
    end,
    ngsildPepContentSet = function(name, text, len)
      check(len, #text)
      w.contents[name] = text
      return w.contentRc or 0
    end,
    ngsildPepAuthenticate = function(method, path, query, authorization, strippedPath, v)
      w.authenticated = { method = method, path = path, query = query, authorization = authorization, strippedPath = strippedPath }
      realFfi.copy(v.title, "Unauthorized")
      realFfi.copy(v.wwwAuthenticate, "Bearer")
      return w.authenticate
    end,
    ngsildPepDecide = function(method, path, query, authorization, strippedPath, body, bodyLen, v)
      w.decided = { method = method, path = path, query = query, authorization = authorization, strippedPath = strippedPath,
                    body = body, bodyLen = bodyLen }
      realFfi.copy(v.title, w.decide.title or "")
      realFfi.copy(v.detail, w.decide.detail or "")
      realFfi.copy(v.wwwAuthenticate, w.decide.wwwAuthenticate or "")
      return w.decide.status
    end,
  }
end

local function world()
  w = {
    log = {}, headers = {}, urls = {}, web = {}, timers = {}, contents = {}, bodyReads = 0,
    method = "GET", decide = { status = 0 }, authenticate = 0, load = fakeLib,
    attr = { ["ngsild-pep"] = { lib = "/opts/lib.so", args = { "--fdscJwks", "/k.json" } } },
  }
  ngx.var = { uri = "/ngsi-ld/v1/entities" }
end

--
-- The plugin's source, once: each test runs it anew, for a module of its own
--
local chunk = assert(loadfile(PLUGIN))

local function plugin()
  package.loaded["ffi"] = ffiFake
  local m = chunk()
  package.loaded["ffi"] = realFfi
  return m
end

local function started()
  local m = plugin()
  m.init()
  return m
end



--
-- The tests
--
local tests = {}
local function test(name, f) tests[#tests + 1] = { name = name, f = f } end

test("theModule", function()
  local m = plugin()
  check(m.name, "ngsild-pep")
  check(m.priority, 2600)
  check(m.version, 0.1)
  check(m.check_schema({}), true)
  check((m.check_schema("x")), false)
end)

test("init", function()
  local path
  w.load = function(p) path = p; return fakeLib() end
  started()
  check(path, "/opts/lib.so")
  check(table.concat(w.args, " "), "--fdscJwks /k.json")
  check(w.logLevel, "WARN")
  check(#w.timers, 0)
  check(#w.log, 1)
  checkFind(w.log[1], "info: ngsild-pep: fdsc.so's decision in the gateway - --fdscJwks /k.json")
end)

test("initTwiceIsOnce", function()
  local loads = 0
  w.load = function() loads = loads + 1; return fakeLib() end
  local m = started()
  m.init()
  check(loads, 1)
end)

test("theLogLevel", function()
  w.attr["ngsild-pep"].log_level = "VERBOSE"
  started()
  check(w.logLevel, "VERBOSE")
end)

test("beforeInitEveryRequestIsA503", function()
  local status, body = plugin().access({}, {})
  check(status, 503)
  check(body.status, 503)
  check(body.type, "about:blank")
  check(body.title, "Service Unavailable")
  check(body.detail, "ngsild-pep is not initialised")
end)

--
-- What keeps the plugin from starting: every request is a 503 that says it, and so does the log
--
local function doesNotStart(detail)
  local m = started()
  local status, body = m.access({}, {})
  check(status, 503)
  checkFind(body.detail, detail)
  checkFind(w.log[1], "error: " .. body.detail)
  check(w.decided, nil)
end

test("noConfiguration", function()
  w.attr = {}
  doesNotStart("plugin_attr ngsild-pep: ")
end)

test("aWrongConfiguration", function()
  w.attr["ngsild-pep"].log_level = "LOUD"
  doesNotStart("plugin_attr ngsild-pep: property \"log_level\" validation failed")
end)

test("noLibrary", function()
  w.load = function(path) return realFfi.load("/nowhere/lib.so") end
  doesNotStart("cannot load /opts/lib.so: /nowhere/lib.so: cannot open shared object file")
end)

test("theLibraryDoesNotStart", function()
  w.initError = "unknown option: --x"
  doesNotStart("ngsild-pep: unknown option: --x")
end)

test("aRequestLetThrough", function()
  local m = started()
  ngx.var = { uri = "/ngsi-ld/v1/entities/urn:b1", args = "type=Building", http_authorization = "Bearer t", http_x_stripped_path = "/urn:b1" }
  check(select("#", m.access({}, {})), 0)
  check(w.decided.method, "GET")
  check(w.decided.path, "/ngsi-ld/v1/entities/urn:b1")
  check(w.decided.query, "type=Building")
  check(w.decided.authorization, "Bearer t")
  check(w.decided.strippedPath, "/urn:b1")
  check(w.decided.body, nil)
  check(w.decided.bodyLen, 0)
end)

test("theBodyIsReadWhereThereIsOne", function()
  local m = started()
  w.body = "{\"id\":\"\0\"}"
  for _, method in ipairs({ "POST", "PATCH", "PUT", "OPTIONS" }) do
    w.method = method
    m.access({}, {})
    check(w.decided.body, w.body)
    check(w.decided.bodyLen, 10)
  end
  check(w.bodyReads, 4)
  for _, method in ipairs({ "GET", "HEAD", "DELETE" }) do
    w.method = method
    m.access({}, {})
    check(w.decided.body, nil)
    check(w.decided.bodyLen, 0)
  end
  check(w.bodyReads, 4)
end)

--
-- A body is read once its sender is known
--
test("noBodyIsReadForAStranger", function()
  local m = started()
  w.method, w.body, w.authenticate = "POST", "{}", 401
  ngx.var = { uri = "/ngsi-ld/v1/entities", args = "a=b", http_authorization = "Bearer t", http_x_stripped_path = "/e" }
  local status, body = m.access({}, {})
  check(status, 401)
  check(body.title, "Unauthorized")
  check(body.detail, "Unauthorized")
  check(w.headers["WWW-Authenticate"], "Bearer")
  check(w.bodyReads, 0)
  check(w.decided, nil)
  local a = w.authenticated
  check(table.concat({ a.method, a.path, a.query, a.authorization, a.strippedPath }, " "), "POST /ngsi-ld/v1/entities a=b Bearer t /e")
end)

--
-- A body that is there and cannot be had is not no body
--
test("theBodyCannotBeRead", function()
  local m = started()
  w.method, w.bodyError = "POST", "/tmp/0001: Too many open files"
  local status, body = m.access({}, {})
  check(status, 503)
  check(body.title, "Service Unavailable")
  check(body.detail, "the request's body cannot be read")
  checkFind(w.log[2], "warn: ngsild-pep: the body: /tmp/0001: Too many open files")
  check(w.decided, nil)
end)

test("theBodyIsTooLarge", function()
  w.attr["ngsild-pep"].max_body_size = 10
  local m = started()
  w.method, w.bodyError = "POST", "request size 11 is greater than the maximum size 10 allowed"
  local status, body = m.access({}, {})
  check(w.maxBody, 10)
  check(status, 413)
  check(body.status, 413)
  check(body.title, "Content Too Large")
  check(w.decided, nil)
end)

test("theBodysSizeByDefault", function()
  local m = started()
  w.method = "POST"
  m.access({}, {})
  check(w.maxBody, 2147483647)                       -- its length is an int for the library
  check((w.decided or {}).body, nil)
end)

test("a401", function()
  local m = started()
  w.decide = { status = 401, title = "Unauthorized", detail = "no access token", wwwAuthenticate = "Bearer realm=\"x\"" }
  local status, body = m.access({}, {})
  check(status, 401)
  check(body.status, 401)
  check(body.type, "about:blank")
  check(body.title, "Unauthorized")
  check(body.detail, "no access token")
  check(w.headers["WWW-Authenticate"], "Bearer realm=\"x\"")
end)

test("a403", function()
  local m = started()
  w.decide = { status = 403, title = "Forbidden", wwwAuthenticate = "none of it" }
  local status, body = m.access({}, {})
  check(status, 403)
  check(body.detail, "Forbidden")                    -- no detail: the title
  check(w.headers["WWW-Authenticate"], nil)
end)

--
-- The fetch
--
local DISCOVERY = "http://v/.well-known/openid-configuration"

local function fetching(fetch, web)
  w.attr["ngsild-pep"].fetch = fetch
  w.web = web
  local m = started()
  return w.timers[1][3], w.timers[1][4], m
end

test("theTimers", function()
  local f, arg = fetching({ jwks = "http://v/jwks" }, {})
  check(#w.timers, 2)
  check(w.timers[1][1], "at")
  check(w.timers[1][2], 0)
  check(w.timers[2][1], "every")
  check(w.timers[2][2], 30)
  check(w.timers[2][3], f)
  check(w.timers[2][4], arg)
  world()
  fetching({ jwks = "http://v/jwks", interval = 2 }, {})
  check(w.timers[2][2], 2)
end)

test("theWorkerExits", function()
  local f, arg = fetching({ jwks = "http://v/jwks" }, {})
  f(true, arg)                                       -- premature: nginx's word for it
  check(#w.urls, 0)
end)

test("theKeysByDiscovery", function()
  local f, arg = fetching({ discovery = DISCOVERY }, { [DISCOVERY] = "{\"jwks_uri\":\"http://v/keys\"}", ["http://v/keys"] = "{\"keys\":[]}" })
  f(false, arg)
  check(table.concat(w.urls, " "), "GET " .. DISCOVERY .. " GET http://v/keys")
  check(w.timeout, 5000)
  check(w.contents.jwks, "{\"keys\":[]}")
  check(w.contents.policies, nil)
  check(#w.log, 1)
end)

test("theDiscoveryFails", function()
  local web = { ["http://v/jwks"] = "{}", ["http://p/policy?page=0&pageSize=100"] = "[]" }
  for _, case in ipairs({ { nil, DISCOVERY .. ": connection refused" }, { { status = 404 }, DISCOVERY .. ": 404" }, { "<html>", "no jwks_uri" },
                          { "{}", "no jwks_uri" }, { "{\"jwks_uri\":1}", "no jwks_uri" }, { "[]", "no jwks_uri" }, { "\"x\"", "no jwks_uri" },
                          { "5", "no jwks_uri" }, { "null", "no jwks_uri" }, { "true", "no jwks_uri" } }) do
    world()
    web[DISCOVERY] = case[1]
    local f, arg = fetching({ discovery = DISCOVERY, jwks = "http://v/jwks", pap = "http://p" }, web)
    f(false, arg)
    checkFind(w.log[2], "warn: ngsild-pep: the discovery document: " .. case[2])
    check(w.contents.jwks, "{}")                     -- the other URL's
    check(w.contents.policies, "[]")                 -- and the policies are fetched all the same
  end
end)

test("theKeysFail", function()
  local f, arg = fetching({ jwks = "http://v/jwks" }, { ["http://v/jwks"] = { status = 500, body = "{}" } })
  f(false, arg)
  check(w.contents.jwks, nil)
  checkFind(w.log[2], "warn: ngsild-pep: the keys: http://v/jwks: 500")
end)

local function pages(...)
  local web = {}
  for i, text in ipairs({ ... }) do web["http://p/policy?page=" .. (i - 1) .. "&pageSize=100"] = text end
  return web
end

test("thePoliciesPageByPage", function()
  local f, arg = fetching({ pap = "http://p" }, pages("[{\"a\":1},{\"b\":[]}]", " [\n{\"c\":{}} ]\n", "[]"))
  f(false, arg)
  check(#w.urls, 3)
  check(#cjson.decode(w.contents.policies), 3)
  check(cjson.decode(w.contents.policies)[3].c ~= nil, true)
end)

test("noPolicies", function()
  local f, arg = fetching({ pap = "http://p" }, pages("[]"))
  f(false, arg)
  check(w.contents.policies, "[]")
end)

--
-- The policies are the PAP's: a number keeps its digits, a member its place
--
test("thePoliciesAsTheyAre", function()
  local policy = "{\"z\":1767225600123456,\"a\":0.12345678901234567,\"list\":[],\"object\":{},\"none\":null,\"s\":\"a\\/b\\u00e9 ][\"}"
  local f, arg = fetching({ pap = "http://p" }, pages("[" .. policy .. "]", "[" .. policy .. "," .. policy .. "]", "[]"))
  f(false, arg)
  check(w.contents.policies, "[" .. policy .. "," .. policy .. "," .. policy .. "]")
end)

test("aNumberThatIsNone", function()
  local f, arg = fetching({ pap = "http://p" }, pages("[{\"a\":1e999}]", "[]"))
  f(false, arg)
  check(w.contents.policies, "[{\"a\":1e999}]")
end)

--
-- A page that fails, the first or a later one: what is there stays
--
test("thePoliciesFail", function()
  for _, case in ipairs({ { nil, "http://p/policy?page=%d&pageSize=100: connection refused" }, { { status = 503 }, "http://p/policy?page=%d&pageSize=100: 503" },
                          { "<html>", "not a JSON array" }, { "{}", "not a JSON array" }, { "{\"error\":\"starting\"}", "not a JSON array" },
                          { "{\"1\":{}}", "not a JSON array" }, { "5", "not a JSON array" }, { "null", "not a JSON array" }, { "", "not a JSON array" } }) do
    for page = 0, 1 do
      world()
      local web = pages("[{}]")
      web["http://p/policy?page=" .. page .. "&pageSize=100"] = case[1]
      local f, arg = fetching({ pap = "http://p" }, web)
      f(false, arg)
      check(w.contents.policies, nil)
      checkFind(w.log[2], "warn: ngsild-pep: the policies: " .. case[2]:format(page))
    end
  end
end)

test("aContentTheLibraryRefuses", function()
  local web = pages("[]")
  web["http://v/jwks"] = "{}"
  local f, arg = fetching({ jwks = "http://v/jwks", pap = "http://p" }, web)
  w.contentRc = -1
  f(false, arg)
  checkFind(w.log[2], "warn: ngsild-pep: the keys: ")
  checkFind(w.log[3], "warn: ngsild-pep: the policies: ")
end)

--
-- A fetch slower than the interval: the next one waits its turn - it would end first, and the older set replace its own
--
test("oneFetchAtATime", function()
  local slow   = true
  local policy = "[{\"v\":1}]"
  local web    = pages("", "[]")
  web["http://p/policy?page=0&pageSize=100"] = function()
    local text = policy
    if slow then coroutine.yield() end
    return text
  end

  local f, arg = fetching({ pap = "http://p" }, web)
  local first  = coroutine.create(f)
  check(coroutine.resume(first, false, arg), true)
  slow, policy = false, "[{\"v\":2}]"
  f(false, arg)
  check(w.contents.policies, nil)
  check(coroutine.resume(first), true)
  check(coroutine.status(first), "dead")
  check(w.contents.policies, "[{\"v\":1}]")
  f(false, arg)
  check(w.contents.policies, "[{\"v\":2}]")
end)

test("aFetchThatBreaksIsNotTheLast", function()
  local web = pages("[]")
  web["http://v/jwks"] = function() error("broken") end
  local f, arg = fetching({ jwks = "http://v/jwks", pap = "http://p" }, web)
  pcall(f, false, arg)
  checkFind(w.log[2], "error: ngsild-pep: the fetch: ")
  web["http://v/jwks"] = "{}"
  f(false, arg)
  check(w.contents.jwks, "{}")
  check(w.contents.policies, "[]")
end)

--
-- inUse - what a request gets once the library's thread has taken what it needs: the policies, and for a token the keys,
-- which may come a refresh later
--
local function inUse(m)
  local status
  for _ = 1, 100 do
    status = m.access({}, {})
    if status ~= 503 then break end
    os.execute("sleep 0.1")
  end
  return status
end

--
-- APISIX reloads its plugins: destroy, and the module anew - on a library that is initialised
--
test("aReload", function()
  local web = { ["http://v/jwks"] = "{}" }
  local f, arg, m = fetching({ jwks = "http://v/jwks" }, web)
  m.destroy()
  f(false, arg)
  check(#w.urls, 0)

  w.initError = "already initialised"
  local new = started()
  checkFind(w.log[2], "warn: ngsild-pep: the plugins are reloaded")
  w.decide = { status = 403, title = "Forbidden" }
  check((new.access({}, {})), 403)
  check((m.access({}, {})), 403)                     -- a request that the old module still has
  w.timers[3][3](false, arg)
  check(#w.urls, 1)
  check(w.contents.jwks, "{}")
end)

--
-- The C library itself, through the plugin: contents that a fetch brings, and what is decided with them. One test: the
-- library is initialised once in a process
--
test("theLibrary", function()
  local POLICY = "{\"@id\":\"urn:p\",\"odrl:uid\":\"urn:p\",\"@type\":\"odrl:Policy\",\"odrl:permission\":{\"odrl:target\":{\"@type\":\"odrl:AssetCollection\"," ..
                 "\"odrl:source\":\"urn:asset\",\"odrl:refinement\":[{\"@type\":\"odrl:Constraint\",\"odrl:leftOperand\":\"ngsi-ld:entityType\"," ..
                 "\"odrl:operator\":{\"@id\":\"odrl:eq\"},\"odrl:rightOperand\":\"Building\"}]},\"odrl:assignee\":{\"@id\":\"vc:any\"}," ..
                 "\"odrl:action\":{\"@id\":\"%s\"}}}"
  local KEYS   = "{\"keys\":[{\"kty\":\"EC\",\"kid\":\"k1\",\"crv\":\"P-256\",\"x\":\"sBtmm2ZHWVtka-iQkEozsEbRTMph0MWosCAdyi4XdDQ\"," ..
                 "\"y\":\"idlqumlUmNEaAgVWPAj1WcMpZvAgHijOCVNLUp3WVuA\"}]}"

  local web = pages("[" .. POLICY:format("odrl:read") .. "]", "[" .. POLICY:format("ngsild:create") .. "]", "[]")
  web["http://v/jwks"] = KEYS
  w.load = function() return realFfi.load(LIB) end
  w.attr["ngsild-pep"].args = { "--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", "http://v", "--fdscRefresh", "1", "--fdscAnonymous" }
  local f, arg, m = fetching({ jwks = "http://v/jwks", pap = "http://p" }, web)
  local status, body = m.access({}, {})
  check(status, 503)
  check(body.detail, "the policies are not loaded yet")

  f(false, arg)
  ngx.var.uri = "/ngsi-ld/v1/entities/urn:ngsi-ld:Building:1"
  check(inUse(m), nil)

  --
  -- Reloaded, and what the first module had of the library collected: it is there, and decides
  --
  m.destroy()
  m, f = nil, nil
  w.timers = {}
  collectgarbage()
  collectgarbage()
  os.execute("sleep 1.5")                            -- the refresh thread has its turn
  m = started()

  ngx.var.uri = "/ngsi-ld/v1/entities"
  status, body = m.access({}, {})
  check(status, 403)
  check(body.title, "Forbidden")
  ngx.var.args = "type=Building"
  check((m.access({}, {})), nil)
  ngx.var.args = nil

  w.method = "POST"
  w.body = "{\"id\":\"urn:b1\",\"type\":\"Building\"}"
  check((m.access({}, {})), nil)
  w.body = "{\"id\":\"urn:b1\",\"type\":\"Lorry\"}"
  check((m.access({}, {})), 403)

  w.method = "GET"
  ngx.var.http_authorization = "Bearer x.y.z"
  check(inUse(m), 401)
  checkFind(w.headers["WWW-Authenticate"], "Bearer error=\"invalid_token\"")
end)



--
-- The lines the plugin's bytecode comes from - what a line hook can report
--
local lines = {}
local function linesOf(f)
  local info = jutil.funcinfo(f)
  for pc = 1, info.bytecodes - 1 do
    lines[jutil.funcinfo(f, pc).currentline] = true
  end
  for i = -1, -info.gcconsts, -1 do
    local k = jutil.funck(f, i)
    if type(k) == "proto" then linesOf(k) end
  end
end
linesOf(chunk)

local ran = {}
debug.sethook(function(_, line)
  if debug.getinfo(2, "S").source == "@" .. PLUGIN then ran[line] = true end
end, "l")

local count, failed = 0, 0
for _, t in ipairs(tests) do
  local wanted = (#arg == 0)
  for _, text in ipairs(arg) do wanted = wanted or (t.name:find(text, 1, true) ~= nil) end
  if wanted then
    world()
    failures = 0
    local ok, err = xpcall(t.f, debug.traceback)
    if not ok then print("  " .. err) end
    ok = ok and (failures == 0)
    print((ok and "ok    " or "FAIL  ") .. "ngsildPepTest.lua." .. t.name)
    count, failed = count + 1, failed + (ok and 0 or 1)
  end
end
debug.sethook()

local all, hit, missed = 0, 0, {}
for line in pairs(lines) do
  all = all + 1
  if ran[line] then hit = hit + 1 else missed[#missed + 1] = line end
end
table.sort(missed)
print(string.format("%d tests, %d failed", count, failed))
print(string.format("%6.1f %%  %4d  %s%s", 100 * hit / all, all, PLUGIN, (#missed > 0) and ("  not run: " .. table.concat(missed, " ")) or ""))
os.exit(((failed == 0) and (count > 0)) and 0 or 1)

//
// FILE            ngsildPepTest.c
//
// AUTHOR          Ken Zangelin
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The library as the plugin calls it. First with a driver of the test's in fdsc.c's place: what the options become, what
// a request is handed over as, what a verdict becomes. Then with fdsc.c itself: keys and policies, and what they decide.
//
#include <stdio.h>                                   // snprintf, fopen
#include <stdlib.h>                                  // mkdtemp, malloc, realloc, free
#include <string.h>                                  // memset, memcpy, strncmp, strlen
#include <unistd.h>                                  // usleep, unlink, rmdir

#include "corArgs/corArgs.h"                         // CorArg, CORARGS_END
#include "corBase/corUnitTest.h"                     // COR_TEST, COR_CHECK*
#include "plugin/AuthDriver.h"                       // AuthDriver, AuthRequest, AuthAnswer, AuthVerdict

#include "mocks.h"                                   // authRegisterMock, mallocMock, strdupMock, pthread_createMock



// -----------------------------------------------------------------------------
//
// The library's interface - what lua/apisix/plugins/ngsild-pep.lua declares for the FFI
//
typedef struct NgsildPepVerdict
{
  int   status;
  char  title[128];
  char  detail[1024];
  char  wwwAuthenticate[512];
} NgsildPepVerdict;

extern int ngsildPepInit(int argc, const char** argv, char* errorBuf, int errorBufSize);
extern int ngsildPepAuthenticate(const char* method, const char* path, const char* query, const char* authorization,
                                 const char* strippedPath, NgsildPepVerdict* vP);
extern int ngsildPepDecide(const char* method, const char* path, const char* query, const char* authorization,
                           const char* strippedPath, const char* body, int bodyLen, NgsildPepVerdict* vP);
extern int ngsildPepContentSet(const char* name, const char* text, int len);
extern int ngsildPepLogInit(const char* level);

static char              errorBuf[512];
static NgsildPepVerdict  verdict;

#define INIT(...)  init((const char*[]) { __VA_ARGS__ }, sizeof((const char*[]) { __VA_ARGS__ }) / sizeof(char*))

static int init(const char** argv, int argc)
{
  errorBuf[0] = 0;
  return ngsildPepInit(argc, argv, errorBuf, sizeof(errorBuf));
}



// -----------------------------------------------------------------------------
//
// The test's driver: its options, what it answers, and what it was asked
//
static char*        optString;
static int          optInt;
static bool         optBool;
static bool         initOk        = true;
static AuthVerdict  authenticated = AuthAllow;
static AuthVerdict  authorized    = AuthAllow;
static AuthAnswer   answer;
static void*        identity      = NULL;
static int          authorizeCalls;
static int          releaseCalls;
static void*        released;

static struct
{
  char  method[16];
  char  path[128];
  int   params;
  char  query[16384];                                // <name>=<value>; for each
  char  authorization[64];
  char  strippedPath[64];
  char  otherHeader[16];
  char  body[64];
  int   bodyLen;
  bool  expandNone;
  char  expandDefault[32];
  bool  entities;
} seen;

static CorArg args[] =
{
  { "--string", "-string", CorArgString, &optString, CorArgOpt, NULL,           NULL,           NULL,           "a string"  },
  { "--int",    "-int",    CorArgInt,    &optInt,    CorArgOpt, (void*) 7,      (void*) 1,      (void*) 100,    "an int"    },
  { "--bool",   "-bool",   CorArgBool,   &optBool,   CorArgOpt, (void*) false,  (void*) false,  (void*) true,   "a boolean" },
  CORARGS_END
};

static bool driverInit(char* buf, int bufSize)
{
  if (initOk == false)
    snprintf(buf, bufSize, "the driver does not start");
  return initOk;
}

static AuthVerdict driverAuthenticate(const AuthRequest* reqP, void** identityP, AuthAnswer* answerP)
{
  int          used  = 0;
  const char*  value;

  snprintf(seen.method, sizeof(seen.method), "%s", reqP->method);
  snprintf(seen.path, sizeof(seen.path), "%s", reqP->path);

  seen.params   = reqP->params;
  seen.query[0] = 0;
  for (int ix = 0; ix < reqP->params; ix++)
    used += snprintf(&seen.query[used], sizeof(seen.query) - used, "%s=%s;", reqP->paramKeyV[ix], reqP->paramValueV[ix]);

  value = reqP->header("aUTHORIZATION");
  snprintf(seen.authorization, sizeof(seen.authorization), "%s", (value != NULL) ? value : "none");
  value = reqP->header("X-Stripped-Path");
  snprintf(seen.strippedPath, sizeof(seen.strippedPath), "%s", (value != NULL) ? value : "none");
  value = reqP->header("Link");
  snprintf(seen.otherHeader, sizeof(seen.otherHeader), "%s", (value != NULL) ? value : "none");

  value = reqP->body(NULL);
  COR_CHECK(value == reqP->body(&seen.bodyLen));
  snprintf(seen.body, sizeof(seen.body), "%.*s", seen.bodyLen, (value != NULL) ? value : "");

  seen.expandNone = (reqP->expand == NULL);
  seen.entities   = reqP->entities;
  snprintf(seen.expandDefault, sizeof(seen.expandDefault), "%s", reqP->expandDefault("Building"));

  *identityP = identity;
  *answerP   = answer;
  return authenticated;
}

static AuthVerdict driverAuthorize(const AuthRequest* reqP, void* id, AuthAnswer* answerP)
{
  (void) reqP;
  COR_CHECK(id == identity);
  ++authorizeCalls;
  *answerP = answer;
  return authorized;
}

static void driverRelease(void* id)
{
  ++releaseCalls;
  released = id;
}

static void driverRegister(AuthDriver* driverP)
{
  COR_CHECK_INT(driverP->abiVersion, AUTH_ABI_VERSION);
  driverP->args         = args;
  driverP->init         = driverInit;
  driverP->authenticate = driverAuthenticate;
  driverP->authorize    = driverAuthorize;
  driverP->release      = driverRelease;
}

static void driverAuthenticateOnly(AuthDriver* driverP)
{
  driverRegister(driverP);
  driverP->args      = NULL;
  driverP->authorize = NULL;
  driverP->release   = NULL;
}

static int decide(const char* query)
{
  return ngsildPepDecide("GET", "/ngsi-ld/v1/entities", query, NULL, NULL, NULL, 0, &verdict);
}



static void* mallocNone(size_t size)      { (void) size; return NULL; }
static char* strdupNone(const char* s)    { (void) s; return NULL; }



COR_TEST(beforeInitNothingGoesThrough)
{
  COR_CHECK_INT(decide(NULL), 503);
  COR_CHECK_INT(verdict.status, 503);
  COR_CHECK_STR(verdict.title, "Service Unavailable");
  COR_CHECK_STR(verdict.detail, "the gateway's NGSI-LD plugin is not initialised");
  COR_CHECK_STR(verdict.wwwAuthenticate, "");
}



COR_TEST(theOptions)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(INIT("--string", "http://verifier:3000", "--int", "42", "--bool"), 0);
  COR_CHECK_STR(errorBuf, "");
  COR_CHECK_STR(optString, "http://verifier:3000");
  COR_CHECK_INT(optInt, 42);
  COR_CHECK_INT(optBool, true);
}



COR_TEST(theDefaults)
{
  authRegisterMock = driverRegister;
  optInt  = 99;
  optBool = true;
  COR_CHECK_INT(init(NULL, 0), 0);
  COR_CHECK_STR(optString, NULL);
  COR_CHECK_INT(optInt, 7);
  COR_CHECK_INT(optBool, false);
}



// -----------------------------------------------------------------------------
//
// The value is a copy: the caller's strings may go after the call
//
COR_TEST(anOptionsValueIsCopied)
{
  char value[] = "did:web:provider";

  authRegisterMock = driverRegister;
  COR_CHECK_INT(INIT("--string", value), 0);
  memset(value, 'x', sizeof(value) - 1);
  COR_CHECK_STR(optString, "did:web:provider");
}



COR_TEST(optionsThatAreRefused)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(INIT("--nosuch", "1"), -1);
  COR_CHECK_STR(errorBuf, "unknown option: --nosuch");
  COR_CHECK_INT(INIT("-int", "1"), -1);
  COR_CHECK_STR(errorBuf, "unknown option: -int");
  COR_CHECK_INT(INIT("--bool", "--int"), -1);
  COR_CHECK_STR(errorBuf, "--int needs a value");
  COR_CHECK_INT(INIT("--int", "3", "--fdscNgsild"), -1);
  COR_CHECK(strncmp(errorBuf, "--fdscNgsild decides on each stored entity", 42) == 0);

  COR_CHECK_INT(decide(NULL), 503);                  // and nothing goes through
  COR_CHECK_INT(INIT("--int", "3"), 0);              // a later init with the right ones does
  COR_CHECK_INT(decide(NULL), 0);
}



// -----------------------------------------------------------------------------
//
// An integer option is an integer, within its limits: here 1 to 100
//
COR_TEST(theIntegers)
{
  static const char* wrong[] = { "", "abc", "12x", "1.5", " ", "0", "-1", "101", "4294967297", "99999999999999999999", "-99999999999999999999" };
  char               expected[128];

  authRegisterMock = driverRegister;

  for (int ix = 0; ix < (int) (sizeof(wrong) / sizeof(wrong[0])); ix++)
  {
    COR_CHECK_INT(INIT("--int", wrong[ix]), -1);
    snprintf(expected, sizeof(expected), "--int: '%s' is not an integer from 1 to 100", wrong[ix]);
    COR_CHECK_STR(errorBuf, expected);
    COR_CHECK_INT(optInt, 7);
  }

  COR_CHECK_INT(INIT("--int", "1", "--int", "100"), 0);
  COR_CHECK_INT(optInt, 100);
}



// -----------------------------------------------------------------------------
//
// The last value of an option counts; no memory for one is an error
//
COR_TEST(theStrings)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(INIT("--string", "one", "--string", "two", "--int", "0"), -1);
  COR_CHECK_STR(optString, "two");

  strdupMock = strdupNone;
  COR_CHECK_INT(INIT("--string", "three"), -1);
  strdupMock = NULL;
  COR_CHECK_STR(errorBuf, "--string: no memory for its value");
  COR_CHECK_STR(optString, NULL);                    // the default, not the last init's

  COR_CHECK_INT(INIT("--string", "four"), 0);
  COR_CHECK_STR(optString, "four");
}



COR_TEST(anOptionOfATypeTheGatewayDoesNotSet)
{
  authRegisterMock = driverRegister;
  args[1].type = CorArgFloat;
  COR_CHECK_INT(init(NULL, 0), -1);
  COR_CHECK_STR(errorBuf, "--int: an option of a type the gateway does not set");
}



COR_TEST(aDriverThatDoesNotStart)
{
  authRegisterMock = driverRegister;
  initOk = false;
  COR_CHECK_INT(init(NULL, 0), -1);
  COR_CHECK_STR(errorBuf, "the driver does not start");
  COR_CHECK_INT(decide(NULL), 503);
}



COR_TEST(initialisedOnce)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(INIT("--int", "3"), 0);
  COR_CHECK_INT(INIT("--int", "4"), -1);
  COR_CHECK_STR(errorBuf, "already initialised");
  COR_CHECK_INT(optInt, 3);
  COR_CHECK_INT(decide(NULL), 0);
}



COR_TEST(theRequestAsTheDriverSeesIt)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);
  COR_CHECK_INT(ngsildPepDecide("POST", "/ngsi-ld/v1/entities", "type=Building", "Bearer abc", "/entities", "{\"id\":1}garbage", 8, &verdict), 0);
  COR_CHECK_STR(seen.method, "POST");
  COR_CHECK_STR(seen.path, "/ngsi-ld/v1/entities");
  COR_CHECK_INT(seen.params, 1);
  COR_CHECK_STR(seen.query, "type=Building;");
  COR_CHECK_STR(seen.authorization, "Bearer abc");
  COR_CHECK_STR(seen.strippedPath, "/entities");
  COR_CHECK_STR(seen.otherHeader, "none");
  COR_CHECK_STR(seen.body, "{\"id\":1}");
  COR_CHECK_INT(seen.bodyLen, 8);
  COR_CHECK_INT(seen.expandNone, true);
  COR_CHECK_STR(seen.expandDefault, "Building");
  COR_CHECK_INT(seen.entities, false);

  //
  // Nothing of it is left for the next one; a length without a body is no body
  //
  COR_CHECK_INT(ngsildPepDecide("GET", "/", NULL, NULL, NULL, NULL, 8, &verdict), 0);
  COR_CHECK_INT(seen.params, 0);
  COR_CHECK_STR(seen.authorization, "none");
  COR_CHECK_STR(seen.strippedPath, "none");
  COR_CHECK_STR(seen.body, "");
  COR_CHECK_INT(seen.bodyLen, 0);
}



COR_TEST(theQueryDecoded)
{
  static const struct { const char* query; int params; const char* decoded; } v[] =
  {
    { "",                              0, ""                              },
    { "&",                             0, ""                              },
    { "type=Building",                 1, "type=Building;"                },
    { "type=A&type=B&limit=2",         3, "type=A;type=B;limit=2;"        },
    { "&&a=1&&b=2&",                   2, "a=1;b=2;"                      },
    { "count",                         1, "count=;"                       },
    { "count=",                        1, "count=;"                       },
    { "=x",                            1, "=x;"                           },
    { "q=a==b",                        1, "q=a==b;"                       },
    { "q=a%3D%3Db%26c",                1, "q=a==b&c;"                     },
    { "q=a+b%2Bc",                     1, "q=a b+c;"                      },
    { "t%79pe=%42uilding",             1, "type=Building;"                },
    { "q=%C3%a9",                      1, "q=\xC3\xA9;"                   },
    { "q=100%",                        1, "q=100%;"                       },
    { "q=100%2",                       1, "q=100%2;"                      },
    { "q=%zz%4x%x4%%41",               1, "q=%zz%4x%x4%A;"                },
    { "q=%+1%-1%4+",                   1, "q=% 1%-1%4 ;"                  }
  };

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    char* query = strdup(v[ix].query);               // on the heap, of the exact length

    COR_CHECK_INT(decide(query), 0);
    COR_CHECK_INT(seen.params, v[ix].params);
    COR_CHECK_STR(seen.query, v[ix].decoded);
    COR_CHECK_STR(query, v[ix].query);               // decoded in a copy
    free(query);
  }
}



COR_TEST(aLongQuery)
{
  static const int lenV[] = { 8190, 8191, 8192, 12000 };

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  for (int ix = 0; ix < 4; ix++)
  {
    char* query = (char*) malloc(lenV[ix] + 1);

    memset(query, 'x', lenV[ix]);
    memcpy(query, "id=", 3);
    query[lenV[ix]] = 0;

    COR_CHECK_INT(decide(query), 0);
    COR_CHECK_INT(seen.params, 1);
    COR_CHECK_INT(strlen(seen.query), lenV[ix] + 1);  // ... and its ';'

    //
    // No memory for the copy: not decided, so not let through
    //
    if (lenV[ix] >= 8192)
    {
      mallocMock = mallocNone;
      COR_CHECK_INT(decide(query), 503);
      mallocMock = NULL;
      COR_CHECK_STR(verdict.title, "Service Unavailable");
      COR_CHECK_STR(verdict.detail, "no memory for the query");
    }

    free(query);
  }
}



// -----------------------------------------------------------------------------
//
// As many parameters as there are: the last one decides as the first
//
COR_TEST(manyParameters)
{
  static const int nV[] = { 127, 128, 129, 1000 };
  char             query[8000];

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  for (int ix = 0; ix < 4; ix++)
  {
    int used = 0;

    for (int n = 1; n < nV[ix]; n++)
      used += snprintf(&query[used], sizeof(query) - used, "a=%d&", n % 10);
    snprintf(&query[used], sizeof(query) - used, "type=B");

    COR_CHECK_INT(decide(query), 0);
    COR_CHECK_INT(seen.params, nV[ix]);
    COR_CHECK_STR(&seen.query[strlen(seen.query) - 7], "type=B;");
  }

  mallocMock = mallocNone;
  COR_CHECK_INT(decide(query), 503);
  COR_CHECK_STR(verdict.detail, "no memory for the query");
}



COR_TEST(aNulInTheQuery)
{
  static const char* v[] = { "type=A%00,B", "type%00x=A", "type=%00", "a=1&b%00" };

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  for (int ix = 0; ix < 4; ix++)
  {
    authenticated = AuthAllow;
    COR_CHECK_INT(decide(v[ix]), 403);
    COR_CHECK_STR(verdict.detail, "a NUL (%00) in the query");
    COR_CHECK_INT(authorizeCalls, 0);
    authenticated = AuthUnauthenticated;             // who it is comes first
    COR_CHECK_INT(decide(v[ix]), 401);
  }
}



COR_TEST(aNulInTheBody)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);
  COR_CHECK_INT(ngsildPepDecide("POST", "/", NULL, NULL, NULL, "{\"type\":\"A\"}\0{\"type\":\"B\"}", 25, &verdict), 0);
  COR_CHECK_STR(seen.body, "");
  COR_CHECK_INT(seen.bodyLen, 0);
  COR_CHECK_INT(ngsildPepDecide("POST", "/", NULL, NULL, NULL, "{}", 2, &verdict), 0);    // the NUL after it is not of it
  COR_CHECK_STR(seen.body, "{}");
  COR_CHECK_INT(ngsildPepDecide("POST", "/", NULL, NULL, NULL, "{}", -5, &verdict), 0);
  COR_CHECK_INT(seen.bodyLen, 0);
}



COR_TEST(theVerdicts)
{
  static const struct { AuthVerdict verdict; int status; const char* title; const char* wwwAuthenticate; } v[] =
  {
    { AuthAllow,            0,   "",                    ""       },
    { AuthUnauthenticated,  401, "Unauthorized",        "Bearer" },
    { AuthDeny,             403, "Forbidden",           ""       },
    { AuthUnavailable,      503, "Service Unavailable", ""       },
    { (AuthVerdict) 4,      503, "Service Unavailable", ""       },          // none that is known: closed
    { (AuthVerdict) -1,     503, "Service Unavailable", ""       }
  };

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    authenticated  = v[ix].verdict;                  // authenticate's
    authorized     = AuthAllow;
    authorizeCalls = 0;
    COR_CHECK_INT(decide(NULL), v[ix].status);
    COR_CHECK_INT(verdict.status, v[ix].status);
    COR_CHECK_STR(verdict.title, v[ix].title);
    COR_CHECK_STR(verdict.detail, "");
    COR_CHECK_STR(verdict.wwwAuthenticate, v[ix].wwwAuthenticate);
    COR_CHECK_INT(authorizeCalls, (v[ix].verdict == AuthAllow) ? 1 : 0);

    authenticated = AuthAllow;                       // authorize's
    authorized    = v[ix].verdict;
    COR_CHECK_INT(decide(NULL), v[ix].status);
    COR_CHECK_STR(verdict.title, v[ix].title);
  }
}



COR_TEST(whatTheDriverAnswers)
{
  char longText[2000];

  memset(longText, 'd', sizeof(longText) - 1);
  longText[sizeof(longText) - 1] = 0;

  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  authenticated = AuthUnauthenticated;
  answer        = (AuthAnswer) { "No Token", "send one", "Bearer error=\"invalid_token\"", false };
  COR_CHECK_INT(decide(NULL), 401);
  COR_CHECK_STR(verdict.title, "No Token");
  COR_CHECK_STR(verdict.detail, "send one");
  COR_CHECK_STR(verdict.wwwAuthenticate, "Bearer error=\"invalid_token\"");

  answer = (AuthAnswer) { longText, longText, longText, false };       // cut at the verdict's sizes
  COR_CHECK_INT(decide(NULL), 401);
  COR_CHECK_INT(strlen(verdict.title), 127);
  COR_CHECK_INT(strlen(verdict.detail), 1023);
  COR_CHECK_INT(strlen(verdict.wwwAuthenticate), 511);

  answer = (AuthAnswer) { NULL, NULL, NULL, false };                   // nothing of the last one stays
  COR_CHECK_INT(decide(NULL), 401);
  COR_CHECK_STR(verdict.title, "Unauthorized");
  COR_CHECK_STR(verdict.detail, "");
}



COR_TEST(theIdentityIsReleased)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(init(NULL, 0), 0);

  COR_CHECK_INT(decide(NULL), 0);                    // no identity: nothing to release
  COR_CHECK_INT(releaseCalls, 0);

  identity = &verdict;
  COR_CHECK_INT(decide(NULL), 0);
  COR_CHECK_INT(releaseCalls, 1);
  COR_CHECK(released == identity);

  authorized = AuthDeny;                             // denied: released all the same
  COR_CHECK_INT(decide(NULL), 403);
  COR_CHECK_INT(releaseCalls, 2);
}



COR_TEST(aDriverThatOnlyAuthenticates)
{
  authRegisterMock = driverAuthenticateOnly;
  COR_CHECK_INT(init(NULL, 0), 0);
  identity = &verdict;
  COR_CHECK_INT(decide(NULL), 0);
  authenticated = AuthUnauthenticated;
  COR_CHECK_INT(decide(NULL), 401);
  COR_CHECK_INT(authorizeCalls, 0);
  COR_CHECK_INT(releaseCalls, 0);
}



// -----------------------------------------------------------------------------
//
// Who it is, alone: the policies are not asked, and what authenticate answers is the answer
//
COR_TEST(authenticateAlone)
{
  authRegisterMock = driverRegister;
  COR_CHECK_INT(ngsildPepAuthenticate("POST", "/a", "b=c", "Bearer t", NULL, &verdict), 503);
  COR_CHECK_INT(init(NULL, 0), 0);

  identity   = &verdict;
  authorized = AuthDeny;
  COR_CHECK_INT(ngsildPepAuthenticate("POST", "/a", "b=%00", "Bearer t", NULL, &verdict), 0);
  COR_CHECK_INT(authorizeCalls, 0);
  COR_CHECK_INT(releaseCalls, 1);
  COR_CHECK_STR(seen.method, "POST");
  COR_CHECK_STR(seen.authorization, "Bearer t");
  COR_CHECK_STR(seen.body, "");

  authenticated = AuthUnauthenticated;
  COR_CHECK_INT(ngsildPepAuthenticate("POST", "/a", NULL, NULL, NULL, &verdict), 401);
  COR_CHECK_STR(verdict.wwwAuthenticate, "Bearer");
}



COR_TEST(theLogLevels)
{
  COR_CHECK_INT(ngsildPepLogInit(NULL), 0);
  COR_CHECK_INT(ngsildPepLogInit("ERR"), 0);
  COR_CHECK_INT(ngsildPepLogInit("VERBOSE"), 0);
  COR_CHECK_INT(ngsildPepLogInit("LOUD"), -1);

  authRegisterMock = driverRegister;                 // initialised: the level stays
  COR_CHECK_INT(init(NULL, 0), 0);
  COR_CHECK_INT(ngsildPepLogInit("LOUD"), 0);
}



// -----------------------------------------------------------------------------
//
// From here on: fdsc.c itself. A key, a token signed with it (it expires in 2100), and three policies: anyone may read
// Buildings, a UserCredential may read Sensors, anyone may create a Building
//
#define ISSUER    "http://verifier.ut"
#define BUILDING  "/ngsi-ld/v1/entities/urn:ngsi-ld:Building:1"
#define SENSOR    "/ngsi-ld/v1/entities/urn:ngsi-ld:Sensor:1"

static const char* jwks =
  "{\"keys\":[{\"kty\":\"EC\",\"kid\":\"k1\",\"crv\":\"P-256\","
  "\"x\":\"sBtmm2ZHWVtka-iQkEozsEbRTMph0MWosCAdyi4XdDQ\",\"y\":\"idlqumlUmNEaAgVWPAj1WcMpZvAgHijOCVNLUp3WVuA\"}]}";

static const char* bearer =
  "Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwOi8vdmVyaWZpZXIudXQiLCJhdWQiOlsiZGF0YS1zZXJ2a"
  "WNlIl0sImlhdCI6MTc2NzIyNTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6ImZ0IiwidmVyaWZpYWJsZUNyZWRlbnRpYWwiOnsidHlwZSI6WyJWZXJpZ"
  "mlhYmxlQ3JlZGVudGlhbCIsIlVzZXJDcmVkZW50aWFsIl0sImlzc3VlciI6ImRpZDp3ZWI6Y29uc3VtZXIiLCJjcmVkZW50aWFsU3ViamVjdCI6e319fQ.jH"
  "LHsMW929jO_mYeS1wuQdKJQEQc47r6dn5-LhUkUNtnXv34XZRh1S40nvpoCZboj_Q-wbmm3kcj5GOmNkg05g";

#define TYPE_IS(type)                                                                                            \
  "\"odrl:target\":{\"@type\":\"odrl:AssetCollection\",\"odrl:source\":\"urn:asset\",\"odrl:refinement\":["      \
  "{\"@type\":\"odrl:Constraint\",\"odrl:leftOperand\":\"ngsi-ld:entityType\",\"odrl:operator\":{\"@id\":\"odrl:eq\"},\"odrl:rightOperand\":\"" type "\"}]}"
#define POLICY(uid, permission)  "{\"@context\":{\"odrl\":\"http://www.w3.org/ns/odrl/2/\"},\"@id\":\"" uid "\",\"odrl:uid\":\"" uid "\"," \
                                 "\"@type\":\"odrl:Policy\",\"odrl:permission\":{" permission "}}"
#define ANYONE                   "\"odrl:assignee\":{\"@id\":\"vc:any\"}"
#define A_USER                   "\"odrl:assignee\":{\"@type\":\"odrl:PartyCollection\",\"odrl:source\":\"urn:user\",\"odrl:refinement\":"      \
                                 "{\"@type\":\"odrl:Constraint\",\"odrl:leftOperand\":{\"@id\":\"vc:type\"},\"odrl:operator\":{\"@id\":\"odrl:hasPart\"}," \
                                 "\"odrl:rightOperand\":{\"@value\":\"UserCredential\",\"@type\":\"xsd:string\"}}}"

static const char* policies =
  "[" POLICY("urn:p:1", TYPE_IS("Building") "," ANYONE ",\"odrl:action\":{\"@id\":\"odrl:read\"}")
  "," POLICY("urn:p:2", TYPE_IS("Sensor")   "," A_USER ",\"odrl:action\":{\"@id\":\"odrl:read\"}")
  "," POLICY("urn:p:3", TYPE_IS("Building") "," ANYONE ",\"odrl:action\":{\"@id\":\"ngsild:create\"}")
  "]";

static int request(const char* method, const char* path, const char* query, const char* token, const char* body)
{
  return ngsildPepDecide(method, path, query, token, NULL, body, (body != NULL) ? strlen(body) : 0, &verdict);
}



// -----------------------------------------------------------------------------
//
// becomes - the refresh thread takes what it was given at its next turn: the status awaited, at most 10 seconds
//
static bool becomes(int status, const char* path, const char* token)
{
  for (int ix = 0; ix < 1000; ix++)
  {
    if (request("GET", path, NULL, token, NULL) == status)
      return true;
    usleep(10000);
  }
  return false;
}

static void memInit(const char* extra)
{
  COR_CHECK_INT(ngsildPepContentSet("jwks", jwks, strlen(jwks)), 0);
  COR_CHECK_INT(ngsildPepContentSet("policies", policies, strlen(policies)), 0);

  if (extra != NULL)
    COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", ISSUER, "--fdscRefresh", "1", extra), 0);
  else
    COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", ISSUER, "--fdscRefresh", "1"), 0);
}



COR_TEST(whatFdscNeeds)
{
  COR_CHECK_INT(init(NULL, 0), -1);
  COR_CHECK_STR(errorBuf, "no keys to check a token with: --fdscDiscovery or --fdscJwks");
  COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks"), -1);
  COR_CHECK_STR(errorBuf, "--fdscJwks needs --fdscIssuer: a token's iss is always checked");
  COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks", "--fdscIssuer", ISSUER), -1);
  COR_CHECK_STR(errorBuf, "no policies to decide with: --fdscPap or --fdscPolicies");
}



static int threadNone(pthread_t* threadP, const pthread_attr_t* attrP, void* (*fn)(void*), void* arg)
{
  (void) threadP; (void) attrP; (void) fn; (void) arg;
  return 11;                                         // EAGAIN
}

COR_TEST(noRefreshThread)
{
  pthread_createMock = threadNone;
  COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", ISSUER), -1);
  COR_CHECK_STR(errorBuf, "cannot start the refresh thread");
  COR_CHECK_INT(request("GET", BUILDING, NULL, bearer, NULL), 503);
}



COR_TEST(tokensAndPolicies)
{
  memInit(NULL);
  COR_CHECK(becomes(0, BUILDING, bearer));
  COR_CHECK_INT(request("GET",  SENSOR, NULL, bearer, NULL), 0);
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", "type=Building&limit=5", bearer, NULL), 0);
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", "type=Lorry", bearer, NULL), 403);
  COR_CHECK_STR(verdict.title, "Forbidden");
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", NULL, bearer, NULL), 403);
  COR_CHECK_INT(request("POST", "/ngsi-ld/v1/entities", NULL, bearer, "{\"id\":\"urn:b1\",\"type\":\"Building\"}"), 0);
  COR_CHECK_INT(request("POST", "/ngsi-ld/v1/entities", NULL, bearer, "{\"id\":\"urn:b1\",\"type\":\"Sensor\"}"), 403);
  COR_CHECK_INT(request("POST", "/ngsi-ld/v1/entities", NULL, bearer, NULL), 403);
  COR_CHECK_INT(request("DELETE", BUILDING, NULL, bearer, NULL), 403);

  char query[2000] = "type=Building";
  for (int ix = 0; ix < 127; ix++)
    strcat(query, "&limit=1");
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", query, bearer, NULL), 0);
  strcat(query, "&type=Lorry");
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", query, bearer, NULL), 403);
  COR_CHECK_INT(request("GET",  "/ngsi-ld/v1/entities", "type=Building%00,Lorry", bearer, NULL), 403);

  COR_CHECK_INT(request("GET", BUILDING, NULL, NULL, NULL), 401);
  COR_CHECK_STR(verdict.title, "Unauthorized");
  COR_CHECK_STR(verdict.wwwAuthenticate, "Bearer");
  COR_CHECK_INT(request("GET", BUILDING, NULL, "Bearer x.y.z", NULL), 401);
  COR_CHECK(strncmp(verdict.wwwAuthenticate, "Bearer error=\"invalid_token\"", 28) == 0);
}



COR_TEST(withoutATokenAsNoOne)
{
  memInit("--fdscAnonymous");
  COR_CHECK(becomes(0, BUILDING, NULL));
  COR_CHECK_INT(request("GET", SENSOR, NULL, NULL, NULL), 403);
  COR_CHECK_INT(request("GET", SENSOR, NULL, bearer, NULL), 0);
}



// -----------------------------------------------------------------------------
//
// The contents are fetched while the gateway runs: none yet is a 503, new ones are in use after a refresh, and ones
// that are not JSON change nothing
//
COR_TEST(theContentsChange)
{
  COR_CHECK_INT(INIT("--fdscJwks", "mem:jwks", "--fdscPolicies", "mem:policies", "--fdscIssuer", ISSUER, "--fdscRefresh", "1"), 0);
  COR_CHECK_INT(request("GET", BUILDING, NULL, bearer, NULL), 503);
  COR_CHECK_STR(verdict.detail, "the verifier's keys are not loaded yet");

  COR_CHECK_INT(ngsildPepContentSet("jwks", jwks, strlen(jwks)), 0);
  COR_CHECK_INT(ngsildPepContentSet("policies", policies, strlen(policies)), 0);
  COR_CHECK(becomes(0, BUILDING, bearer));

  COR_CHECK_INT(ngsildPepContentSet("policies", "<html>", 6), 0);
  usleep(2200000);                                   // two refreshes
  COR_CHECK_INT(request("GET", BUILDING, NULL, bearer, NULL), 0);

  COR_CHECK_INT(ngsildPepContentSet("policies", "[]", 2), 0);
  COR_CHECK(becomes(403, BUILDING, bearer));
}



COR_TEST(theFiles)
{
  char  dir[64] = "/tmp/ngsildPepTest.XXXXXX";
  char  keyPath[128];
  char  policyPath[128];
  FILE* fP;

  COR_CHECK(mkdtemp(dir) != NULL);
  snprintf(keyPath,    sizeof(keyPath),    "%s/jwks.json",     dir);
  snprintf(policyPath, sizeof(policyPath), "%s/policies.json", dir);
  fP = fopen(keyPath, "w");     fputs(jwks, fP);      fclose(fP);
  fP = fopen(policyPath, "w");  fputs(policies, fP);  fclose(fP);

  COR_CHECK_INT(INIT("--fdscJwks", keyPath, "--fdscPolicies", policyPath, "--fdscIssuer", ISSUER), 0);
  COR_CHECK(becomes(0, BUILDING, bearer));
  COR_CHECK_INT(request("GET", BUILDING, NULL, NULL, NULL), 401);

  unlink(keyPath);
  unlink(policyPath);
  rmdir(dir);
}



// -----------------------------------------------------------------------------
//
// What a client may send: every part of a request cut short at each length, and with each byte another - an answer to
// each, one of the four there are
//
static bool answered(int status)
{
  return (status == 0) || (status == 401) || (status == 403) || (status == 503);
}

COR_TEST(anyRequestIsAnswered)
{
  static const char* body  = "{\"id\":\"urn:b1\",\"type\":[\"Building\",\"\\u00e9\"],\"size\":{\"type\":\"Property\",\"value\":-1.5e3}}";
  static const char* query = "type=Building&id=urn%3Ab1&q=a%3D%3D1+2&&x";
  int                wrong = 0;

  memInit(NULL);
  COR_CHECK(becomes(0, BUILDING, bearer));

  for (int len = 0; len <= (int) strlen(body); len++)
  {
    char* cut = (char*) malloc(len + 1);             // no NUL after it: the length says where it ends

    memcpy(cut, body, len);
    cut = (char*) realloc(cut, (len > 0) ? len : 1);
    if (answered(ngsildPepDecide("POST", "/ngsi-ld/v1/entities", NULL, bearer, NULL, cut, len, &verdict)) == false)
      ++wrong;

    for (int c = 0; (c < 256) && (len > 0); c += 5)
    {
      cut[len - 1] = (char) c;
      if (answered(ngsildPepDecide("POST", "/ngsi-ld/v1/entities", NULL, bearer, NULL, cut, len, &verdict)) == false)
        ++wrong;
    }
    free(cut);
  }

  for (int len = 0; len < (int) strlen(query); len++)
  {
    char* changed = strdup(query);

    for (int c = 0; c < 256; c++)
    {
      changed[len] = (char) c;
      if (answered(request("GET", "/ngsi-ld/v1/entities", changed, bearer, NULL)) == false)
        ++wrong;
    }
    free(changed);
  }

  for (int len = 0; len < (int) strlen(bearer); len++)
  {
    char* changed = strdup(bearer);

    changed[len] = '~';                              // in no base64url
    if (request("GET", BUILDING, NULL, changed, NULL) != 401)
      ++wrong;
    changed[len] = 0;
    if (request("GET", BUILDING, NULL, changed, NULL) != 401)
      ++wrong;
    free(changed);
  }

  COR_CHECK_INT(wrong, 0);
}



COR_TEST(aBodyNestedDeep)
{
  int   depth = 200000;
  char* body  = (char*) malloc(depth + 16);

  memcpy(body, "{\"type\":", 8);
  memset(&body[8], '[', depth);

  memInit(NULL);
  COR_CHECK(becomes(0, BUILDING, bearer));
  COR_CHECK_INT(ngsildPepDecide("POST", "/ngsi-ld/v1/entities", NULL, bearer, NULL, body, depth + 8, &verdict), 403);
  free(body);
}

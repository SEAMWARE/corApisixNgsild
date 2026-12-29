//
// FILE            fdscFetchFileTest.c
//
// AUTHOR          Ken Zangelin
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The gateway's fdscFetch: a file, or a content handed over by name (mem:<name>)
//
#include <limits.h>                                  // LONG_MAX
#include <pthread.h>                                 // pthread_*
#include <stdio.h>                                   // snprintf, fopen
#include <stdlib.h>                                  // mkstemp, atexit, malloc, free
#include <string.h>                                  // memset, memcpy, strcpy, strlen, strspn
#include <unistd.h>                                  // close, unlink

#include "corAlloc/corAllocBufferInit.h"             // corAllocBufferInit
#include "corAlloc/corAllocBufferReset.h"            // corAllocBufferReset
#include "corBase/corUnitTest.h"                     // COR_TEST, COR_CHECK*

#include "fdscFetch.h"                               // fdscFetch
#include "mocks.h"                                   // mallocMock, corAllocMock, ftellMock

extern int fdscFetchContentSet(const char* name, const char* text, int len);   // fdscFetchFile.c



// -----------------------------------------------------------------------------
//
// The arena a fetch allocates in, and what it says when it fails
//
static CorAlloc  ka;
static char      kaBuf[1024];
static char      errorBuf[256];

static char* fetch(const char* where)
{
  errorBuf[0] = 0;
  return fdscFetch(where, &ka, errorBuf, sizeof(errorBuf));
}

static void arenaOpen(void)   { corAllocBufferInit(&ka, kaBuf, sizeof(kaBuf), 4096, NULL, "fetch test"); }
static void arenaClose(void)  { corAllocBufferReset(&ka, false); }

static void* mallocNone(size_t size)                               { (void) size; return NULL; }
static char* corAllocNone(CorAlloc* kaP, unsigned long long size)  { (void) kaP; (void) size; return NULL; }
static long  ftellFails(FILE* fP)                                  { (void) fP; return -1; }
static long  ftellTooLong(FILE* fP)                                { return __real_ftell(fP) + 10; }
static long  ftellMax(FILE* fP)                                    { (void) fP; return LONG_MAX; }



// -----------------------------------------------------------------------------
//
// fileMake - a file with this text, its path; removed when the test ends
//
static char path[64];

static void fileRemove(void)  { unlink(path); }

static const char* fileMake(const char* text)
{
  if (path[0] == 0)
  {
    strcpy(path, "/tmp/fdscFetchFileTest.XXXXXX");
    int fd = mkstemp(path);
    COR_CHECK(fd >= 0);
    close(fd);
    atexit(fileRemove);
  }

  FILE* fP = fopen(path, "w");
  COR_CHECK(fP != NULL);
  fputs(text, fP);
  fclose(fP);
  return path;
}



COR_TEST(aFile)
{
  arenaOpen();
  COR_CHECK_STR(fetch(fileMake("{\"keys\": []}")), "{\"keys\": []}");
  COR_CHECK_STR(errorBuf, "");
  COR_CHECK_STR(fetch(fileMake("")), "");
  arenaClose();
}



COR_TEST(aFileLargerThanTheArena)
{
  char* big = (char*) malloc(100001);
  memset(big, 'x', 100000);
  big[100000] = 0;

  arenaOpen();
  COR_CHECK_STR(fetch(fileMake(big)), big);
  arenaClose();
  free(big);
}



COR_TEST(aFileUrl)
{
  char url[96];

  fileMake("[1]");
  snprintf(url, sizeof(url), "file://%s", path);

  arenaOpen();
  COR_CHECK_STR(fetch(url), "[1]");
  COR_CHECK(fetch("file:///nowhere/jwks.json") == NULL);
  COR_CHECK_STR(errorBuf, "cannot open '/nowhere/jwks.json'");
  arenaClose();
}



COR_TEST(aFileThatIsNotThere)
{
  arenaOpen();
  COR_CHECK(fetch("/nowhere/jwks.json") == NULL);
  COR_CHECK_STR(errorBuf, "cannot open '/nowhere/jwks.json'");
  arenaClose();
}



// -----------------------------------------------------------------------------
//
// A file whose size cannot be had, that ends before its size, that there is no memory for
//
COR_TEST(aFileThatCannotBeRead)
{
  char  expected[160];

  fileMake("[]");
  snprintf(expected, sizeof(expected), "cannot read '%s'", path);
  arenaOpen();

  ftellMock = ftellFails;
  COR_CHECK(fetch(path) == NULL);
  COR_CHECK_STR(errorBuf, expected);

  ftellMock = ftellTooLong;
  COR_CHECK(fetch(path) == NULL);
  COR_CHECK_STR(errorBuf, expected);
  ftellMock = NULL;

  corAllocMock = corAllocNone;
  COR_CHECK(fetch(path) == NULL);
  COR_CHECK_STR(errorBuf, expected);
  corAllocMock = NULL;

  COR_CHECK_STR(fetch(path), "[]");
  arenaClose();
}



// -----------------------------------------------------------------------------
//
// A directory opens as a file does, and its size is what the file system makes of it: LONG_MAX on ext4
//
COR_TEST(aDirectory)
{
  arenaOpen();
  ftellMock = ftellMax;
  COR_CHECK(fetch("/tmp") == NULL);
  COR_CHECK_STR(errorBuf, "cannot read '/tmp'");
  arenaClose();
}



COR_TEST(aUrlIsRefused)
{
  arenaOpen();
  COR_CHECK(fetch("http://verifier:3000/jwks") == NULL);
  COR_CHECK_STR(errorBuf, "'http://verifier:3000/jwks': a URL - in the gateway: a file, or mem:<name> (the plugin's fetch)");
  COR_CHECK(fetch("https://verifier/jwks") == NULL);
  COR_CHECK_STR(errorBuf, "'https://verifier/jwks': a URL - in the gateway: a file, or mem:<name> (the plugin's fetch)");
  arenaClose();
}



COR_TEST(aContentByName)
{
  arenaOpen();
  COR_CHECK(fetch("mem:jwks") == NULL);
  COR_CHECK_STR(errorBuf, "'mem:jwks': not fetched yet");

  COR_CHECK_INT(fdscFetchContentSet("jwks", "{\"keys\":[1]}", 12), 0);
  COR_CHECK_INT(fdscFetchContentSet("policies", "[]", 2), 0);
  COR_CHECK_STR(fetch("mem:jwks"), "{\"keys\":[1]}");
  COR_CHECK_STR(fetch("mem:policies"), "[]");
  COR_CHECK(fetch("mem:other") == NULL);

  //
  // Replaced whole - by a shorter one, an empty one
  //
  COR_CHECK_INT(fdscFetchContentSet("jwks", "{}", 2), 0);
  COR_CHECK_STR(fetch("mem:jwks"), "{}");
  COR_CHECK_INT(fdscFetchContentSet("jwks", "", 0), 0);
  COR_CHECK_STR(fetch("mem:jwks"), "");
  COR_CHECK_STR(fetch("mem:policies"), "[]");
  arenaClose();
}



// -----------------------------------------------------------------------------
//
// The content is copied: len bytes of it, whatever comes after them, and the caller may free his
//
COR_TEST(aContentIsCopied)
{
  char* text = (char*) malloc(4);
  memcpy(text, "abcd", 4);                           // no NUL after it

  arenaOpen();
  COR_CHECK_INT(fdscFetchContentSet("jwks", text, 4), 0);
  free(text);

  char* got = fetch("mem:jwks");
  COR_CHECK_STR(got, "abcd");
  COR_CHECK_INT(fdscFetchContentSet("jwks", "new", 3), 0);
  COR_CHECK_STR(got, "abcd");                        // what a fetch gave stays as it was
  arenaClose();
}



COR_TEST(theNamesAndHowMany)
{
  char name31[32];
  char name32[33];
  char name[16];

  memset(name31, 'a', 31);  name31[31] = 0;
  memset(name32, 'a', 32);  name32[32] = 0;

  COR_CHECK_INT(fdscFetchContentSet(name32, "x", 1), -1);
  COR_CHECK_INT(fdscFetchContentSet(name31, "x", 1), 0);

  for (int ix = 1; ix < 8; ix++)
  {
    snprintf(name, sizeof(name), "c%d", ix);
    COR_CHECK_INT(fdscFetchContentSet(name, name, 2), 0);
  }

  COR_CHECK_INT(fdscFetchContentSet("c8", "c8", 2), -1);     // eight, no more
  COR_CHECK_INT(fdscFetchContentSet("c7", "C7", 2), 0);      // one of them is replaced all the same

  arenaOpen();
  COR_CHECK_STR(fetch("mem:c1"), "c1");
  COR_CHECK_STR(fetch("mem:c7"), "C7");
  COR_CHECK(fetch("mem:c8") == NULL);
  arenaClose();
}



COR_TEST(noNameOrNoLength)
{
  COR_CHECK_INT(fdscFetchContentSet("", "x", 1), -1);
  COR_CHECK_INT(fdscFetchContentSet("jwks", "x", -1), -1);

  arenaOpen();
  COR_CHECK(fetch("mem:") == NULL);
  COR_CHECK_STR(errorBuf, "'mem:': not fetched yet");
  COR_CHECK(fetch("mem:jwks") == NULL);
  arenaClose();
}



COR_TEST(noMemoryForAContent)
{
  arenaOpen();
  COR_CHECK_INT(fdscFetchContentSet("jwks", "old", 3), 0);

  mallocMock = mallocNone;
  COR_CHECK_INT(fdscFetchContentSet("jwks", "new", 3), -1);
  mallocMock = NULL;
  COR_CHECK_STR(fetch("mem:jwks"), "old");

  corAllocMock = corAllocNone;
  COR_CHECK(fetch("mem:jwks") == NULL);
  corAllocMock = NULL;
  arenaClose();
}



// -----------------------------------------------------------------------------
//
// One thread sets a content while another fetches it, as nginx's thread and the refresh thread do: what is fetched is
// always one whole content
//
static void* setter(void* arg)
{
  char text[2000];

  for (int ix = 0; ix < 2000; ix++)
  {
    int len = 1 + (ix * 37) % 1999;

    memset(text, 'a' + ix % 26, len);
    if (fdscFetchContentSet("jwks", text, len) != 0)
      return NULL;
  }
  return arg;
}

COR_TEST(setWhileFetched)
{
  pthread_t  thread;
  void*      result  = NULL;
  int        mixed   = 0;

  COR_CHECK_INT(fdscFetchContentSet("jwks", "z", 1), 0);
  COR_CHECK_INT(pthread_create(&thread, NULL, setter, &mixed), 0);

  for (int ix = 0; ix < 2000; ix++)
  {
    arenaOpen();
    char* text = fetch("mem:jwks");
    if ((text == NULL) || (text[0] == 0) || (strspn(text, (char[2]) { text[0], 0 }) != strlen(text)))
      ++mixed;
    arenaClose();
  }

  pthread_join(thread, &result);
  COR_CHECK_INT(mixed, 0);
  COR_CHECK(result == &mixed);
}

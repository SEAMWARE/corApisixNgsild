#ifndef CORAPISIXNGSILD_TEST_MOCKS_H_
#define CORAPISIXNGSILD_TEST_MOCKS_H_

//
// FILE            mocks.h
//
// AUTHOR          Ken Zangelin
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The functions that a test can replace - see COR_MOCK in corBase/corUnitTest.h. One line each: the makefile reads them.
// authRegister is fdsc.c's: replaced, the gateway's own code runs with a driver of the test's.
//
#include <pthread.h>                    // pthread_t, pthread_attr_t
#include <stddef.h>                     // size_t
#include <stdio.h>                      // FILE

#include "corBase/corUnitTest.h"        // COR_MOCK
#include "corAlloc/CorAlloc.h"          // CorAlloc
#include "plugin/AuthDriver.h"          // AuthDriver

COR_MOCK(void*, malloc, (size_t size), (size))
COR_MOCK(char*, strdup, (const char* s), (s))
COR_MOCK(long, ftell, (FILE* fP), (fP))
COR_MOCK(int, pthread_create, (pthread_t* threadP, const pthread_attr_t* attrP, void* (*fn)(void*), void* arg), (threadP, attrP, fn, arg))
COR_MOCK(char*, corAlloc, (CorAlloc* kaP, unsigned long long size), (kaP, size))
COR_MOCK(void, authRegister, (AuthDriver* driverP), (driverP))

#endif  // CORAPISIXNGSILD_TEST_MOCKS_H_

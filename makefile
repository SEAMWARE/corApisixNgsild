#
# makefile - libngsildpep.so: the decision of the APISIX NGSI-LD plugin - coraine's fdsc.so code, compiled from
# its sources (CORAINE: a coraine checkout), with the Cor-Libs (COR_LIBS: their parent directory) linked in
#
# Copyright 2026 Seamware
# SPDX-License-Identifier: Apache-2.0
#
COR_LIBS     ?= ..
CORAINE      ?= $(COR_LIBS)/coraine
FDSC         := $(CORAINE)/src/plugins/auth/fdsc

FDSC_SOURCES := fdsc.c fdscBase64.c fdscIdentity.c fdscJwt.c fdscKeys.c fdscPolicy.c fdscTokenCache.c
SOURCES      := src/ngsildPep.c src/fdscFetchFile.c $(addprefix $(FDSC)/,$(FDSC_SOURCES))
LIBS_STATIC  := corJson corTree corAlloc corLog corBase
ARCHIVES     := $(foreach l,$(LIBS_STATIC),$(COR_LIBS)/$(l)/obj/release/lib$(l).a)

CFLAGS       := -O2 -Wall -Werror -fPIC -fvisibility=hidden -I$(COR_LIBS) -I$(CORAINE)/src/lib -I$(FDSC) -Isrc
#
# nodelete: the refresh thread runs in the library for as long as the process does, whoever closes it - LuaJIT does, when
# the module that loaded it is collected
#
LDFLAGS      := -shared -Wl,--no-undefined -Wl,--exclude-libs,ALL -Wl,-z,nodelete
LDLIBS       := -lcrypto -lpthread -lm

OBJDIR       := obj
OBJS         := $(patsubst %.c,$(OBJDIR)/%.o,$(notdir $(SOURCES)))

vpath %.c src $(FDSC)

all: libngsildpep.so

libngsildpep.so: $(OBJS) $(ARCHIVES)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) -Wl,--start-group $(ARCHIVES) -Wl,--end-group $(LDLIBS)

$(OBJDIR)/%.o: %.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c $< -o $@

#
# The unit tests - test/<source>Test.c, one per source file of this repository, with the runner of the cor libs
# ($(COR_LIBS)/corBase/corUnitTest.c). Their objects, and those of the sources, in obj/<UT>: a flavour each
#
# test            the unit tests, built as the library is; T="<text> ..." - only those with the text in their name
# test-san        under the address and undefined-behaviour sanitizers
# test-valgrind   under valgrind: an error or a leak fails the test it is in
# coverage        the lines each of the two source files has, and how many of them the tests ran
# test-lua        the plugin (lua/) in the APISIX image's LuaJIT, with dist/debian-12/libngsildpep.so
#                 (./build-in-docker.sh), and the lines of it that the tests ran
#
UT           ?= test
UTDIR         = $(OBJDIR)/$(UT)
UT_CFLAGS     = -MMD -MP
UT_SOURCES    = $(SOURCES) test/ngsildPepTest.c test/fdscFetchFileTest.c test/mocks.c $(COR_LIBS)/corBase/corUnitTest.c
UT_OBJS       = $(patsubst %.c,$(UTDIR)/%.o,$(notdir $(UT_SOURCES)))
UT_MOCKS      = $(shell awk -F', *' '/^COR_MOCK/ { print $$2 }' test/mocks.h)
APISIX_IMAGE ?= apache/apisix:3.17.0-debian

vpath %.c test $(COR_LIBS)/corBase

$(UTDIR)/%.o: %.c
	@mkdir -p $(UTDIR)
	$(CC) $(CFLAGS) $(UT_CFLAGS) $(UT_FLAGS) -c $< -o $@

$(UTDIR)/unitTest: $(UT_OBJS) $(ARCHIVES)
	$(CC) $(UT_FLAGS) -o $@ $(UT_OBJS) -Wl,--start-group $(ARCHIVES) -Wl,--end-group $(LDLIBS) $(UT_MOCKS:%=-Wl,--wrap=%)

test: $(UTDIR)/unitTest
	$(UTDIR)/unitTest $(T)

test-san:
	$(MAKE) UT=san UT_FLAGS="-g -U_FORTIFY_SOURCE -fsanitize=address,undefined -fno-sanitize-recover=undefined" test

test-valgrind: $(UTDIR)/unitTest
	valgrind -q --leak-check=full --show-leak-kinds=definite,indirect --errors-for-leak-kinds=definite,indirect --error-exitcode=9 $(UTDIR)/unitTest $(T)

coverage:
	@rm -f $(OBJDIR)/cov/*.gcda
	$(MAKE) UT=cov UT_FLAGS="--coverage -O0" test > $(OBJDIR)/coverage.log || { cat $(OBJDIR)/coverage.log; exit 1; }
	@for f in src/ngsildPep.c src/fdscFetchFile.c; do                                                 \
	   gcov -n -o $(OBJDIR)/cov $$f 2> /dev/null | grep -A1 "^File '$$f'" |                             \
	   sed -n "s|^Lines executed:\([0-9.]*\)% of \([0-9]*\)|\1 \2 $$f|p";                              \
	 done | awk '{ printf "%6.1f %%  %4d  %s\n", $$1, $$2, $$3 }'

test-lua:
	docker run --rm -v "$(CURDIR):/pep:ro" -w /pep --entrypoint /usr/local/openresty/luajit/bin/luajit $(APISIX_IMAGE) test/ngsildPepTest.lua $(T)

clean:
	rm -rf $(OBJDIR) libngsildpep.so

.PHONY: all clean test test-san test-valgrind coverage test-lua

-include $(wildcard $(UTDIR)/*.d)

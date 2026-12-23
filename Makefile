ifneq ($(realpath .env),)
include .env
endif

PATH  := $(PATH):/usr/local/libexec:/usr/libexec
# The recipes use bash features (here-strings, brace expansion, pipefail), so
# bash is named explicitly instead of relying on what /bin/sh happens to be.
SHELL := PATH='$(PATH)' /bin/bash -o 'pipefail'

DEP_DIR = dep
INC_DIR = inc
LIB_DIR = lib
OUT_DIR = out
SRC_DIR = src
TMP_DIR = tmp

VERSION := $(shell cat VERSION)

# LuaJIT can come from an existing install (LUAJIT_PREFIX=/usr/local, the
# default) or be built from a pinned source tarball as a universal binary with
# `make LUAJIT_PREFIX=dep/luajit` (what CI does).
LUAJIT_PREFIX ?= /usr/local
LUAJIT        ?= $(LUAJIT_PREFIX)/bin/luajit
LUAJIT_COMMIT ?= b82d612fe6d4d9901e63cb9fb9d7ddd201b03180
LUAJIT_SHA256 ?= f3d3ac2702e8fac5e7db30d8ac8092e5180113f769d6f5ae0ac88d1f79c2ae9e
LUAJIT_ARCHES ?= arm64 x86_64
LUAJIT_DYLIB  := libluajit-5.1.2.dylib
# The pinned LuaJIT is configured for its final place under dep/, so that
# `luajit -b` finds its jit.* modules there.
LUAJIT_BUILD_PREFIX := $(abspath $(DEP_DIR)/luajit)
LUAJIT_MAKE_ARGS = MACOSX_DEPLOYMENT_TARGET='$(MACOSX_DEPLOYMENT_TARGET)' CC='$(CC)' HOST_CC='$(CC) -isysroot $(SDK_PATH)' TARGET_FLAGS='-arch $* -isysroot $(SDK_PATH) -mmacosx-version-min=$(MACOSX_DEPLOYMENT_TARGET)' PREFIX='$(LUAJIT_BUILD_PREFIX)'

# make's built-in default for CC is "cc", which would hide the ?= below.
ifeq ($(origin CC),default)
CC                := $(shell xcrun -f clang)
endif
CC                ?= $(shell xcrun -f clang)
CODESIGN          ?= $(shell xcrun -f codesign)
INSTALL_NAME_TOOL ?= $(shell xcrun -f install_name_tool)
LIPO              ?= $(shell xcrun -f lipo)
NOTARYTOOL        ?= $(shell xcrun -f notarytool)
STAPLER           ?= $(shell xcrun -f stapler)

ARCHES                   ?= $(shell '$(LIPO)' -detailed_info '$(LIB_DIR)/$(LUAJIT_DYLIB)' | awk '$$1 == "Non-fat" { print $$NF; }; $$1 == "architecture" { print $$2; };' | sort)
MACOSX_DEPLOYMENT_TARGET ?= 10.15
SDK_PATH                 ?= $(shell xcrun --show-sdk-path)
EXTRA_CFLAGS             ?=

EMBEDDED_PLIST         := $(shell openssl smime -verify -noverify -inform 'der' -in '$(SRC_DIR)/embedded.provisionprofile')
APPLICATION_IDENTIFIER := $(shell PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' '/dev/stdin' <<< '$(EMBEDDED_PLIST)')
TEAM_IDENTIFIER        := $(shell PlistBuddy -c 'Print :Entitlements:com.apple.developer.team-identifier' '/dev/stdin' <<< '$(EMBEDDED_PLIST)')
PROFILE_NAME           := $(shell PlistBuddy -c 'Print :Name' '/dev/stdin' <<< '$(EMBEDDED_PLIST)')
TEAM_NAME              := $(shell PlistBuddy -c 'Print :TeamName' '/dev/stdin' <<< '$(EMBEDDED_PLIST)')

BUNDLE_NAME       ?= $(PROFILE_NAME)
BUNDLE_IDENTIFIER ?= $(shell cut -d '.' -f '2-' <<< '$(APPLICATION_IDENTIFIER)')
BUNDLE_COPYRIGHT  ?= $(shell date +'© %Y $(TEAM_NAME). All rights reserved.')

KEYCHAIN_PROFILE   ?= $(TEAM_IDENTIFIER)
SIGNING_IDENTITY   ?= $(TEAM_IDENTIFIER)
INSTALLER_IDENTITY ?=
PKG_IDENTIFIER     ?= $(BUNDLE_IDENTIFIER).pkg

# SIGNING_IDENTITY=- signs ad hoc, which is what CI ships. An ad hoc signature
# cannot carry the restricted Endpoint Security entitlement (AMFI would refuse to
# launch the binary), so it is left out and notarization is skipped. See
# docs/signing.md for signing a release afterwards.
#
# Notarization is opt-in with NOTARIZE=1, so ordinary rebuilds don't submit to
# Apple each time. DISABLE_NOTARIZATION still turns it off.
AD_HOC := $(filter -,$(SIGNING_IDENTITY))
NOTARIZE ?=
ifneq ($(AD_HOC),)
override NOTARIZE :=
endif
ifneq ($(DISABLE_NOTARIZATION),)
override NOTARIZE :=
endif
ENTITLEMENTS_FLAGS = $(if $(AD_HOC),,--entitlements '$(TMP_DIR)/$(BUNDLE_NAME).entitlements')
TIMESTAMP_FLAGS    = $(if $(AD_HOC),,--timestamp)

PKG := $(OUT_DIR)/$(BUNDLE_NAME)-$(VERSION).pkg

all: clean build
.PHONY: all

build: $(OUT_DIR)/$(BUNDLE_NAME).app
.PHONY: build

pkg: $(PKG)
.PHONY: pkg

luajit: $(DEP_DIR)/luajit/lib/$(LUAJIT_DYLIB)
.PHONY: luajit

# Runs the built app without the Endpoint Security entitlement.
smoke-test: build
	tests/smoke/run.sh '$(OUT_DIR)/$(BUNDLE_NAME).app/Contents/MacOS/$(BUNDLE_NAME)' '$(LUAJIT)'
.PHONY: smoke-test

# Checks that LuaJIT lays out every Endpoint Security type and enum the way C
# does, on each architecture in the build that this Mac can run.
layout-test: $(TMP_DIR)/cdef.i $(TMP_DIR)/schema.lua $(LIB_DIR)/$(LUAJIT_DYLIB) $(LUAJIT)
	tests/layout/run.sh '$(LUAJIT)' '$(TMP_DIR)/schema.lua' '$(TMP_DIR)/cdef.i' '$(CC)' '$(SDK_PATH)' '$(MACOSX_DEPLOYMENT_TARGET)' $(ARCHES)
.PHONY: layout-test

test: layout-test unit-test smoke-test
.PHONY: test

clean:
	rm -Rf '$(INC_DIR)' '$(LIB_DIR)' '$(OUT_DIR)' '$(TMP_DIR)'
.PHONY: clean

distclean: clean
	rm -Rf '$(DEP_DIR)'
.PHONY: distclean

# LuaJIT, built from a pinned tarball for every arch in LUAJIT_ARCHES and merged
# with lipo. The x86_64 slice is cross-compiled when the host is arm64.
$(DEP_DIR)/LuaJIT-$(LUAJIT_COMMIT).tar.gz:
	mkdir -p '$(DEP_DIR)'
	curl -fsSL --retry 4 -o '$@!' 'https://github.com/LuaJIT/LuaJIT/archive/$(LUAJIT_COMMIT).tar.gz'
	echo '$(LUAJIT_SHA256)  $@!' | shasum -a 256 -c -
	mv -f '$@'{'!',''}

$(DEP_DIR)/luajit-%/.done: $(DEP_DIR)/LuaJIT-$(LUAJIT_COMMIT).tar.gz
	rm -Rf '$(@D)'
	mkdir -p '$(@D)/src' '$(@D)/root'
	tar -xzf '$<' --strip-components 1 -C '$(@D)/src'
	MACOSX_DEPLOYMENT_TARGET='$(MACOSX_DEPLOYMENT_TARGET)' $(MAKE) -C '$(@D)/src' $(LUAJIT_MAKE_ARGS) amalg
	MACOSX_DEPLOYMENT_TARGET='$(MACOSX_DEPLOYMENT_TARGET)' $(MAKE) -C '$(@D)/src' $(LUAJIT_MAKE_ARGS) DESTDIR='$(abspath $(@D)/root)' install
	touch '$@'

$(DEP_DIR)/luajit/lib/$(LUAJIT_DYLIB): $(patsubst %,$(DEP_DIR)/luajit-%/.done,$(LUAJIT_ARCHES))
	rm -Rf '$(DEP_DIR)/luajit'
	mkdir -p '$(DEP_DIR)/luajit/bin' '$(DEP_DIR)/luajit/include' '$(DEP_DIR)/luajit/lib' '$(DEP_DIR)/luajit/share'
	cp -Rf '$(DEP_DIR)/luajit-$(firstword $(LUAJIT_ARCHES))/root$(LUAJIT_BUILD_PREFIX)/include/luajit-2.1' '$(DEP_DIR)/luajit/include/'
	cp -Rf '$(DEP_DIR)/luajit-$(firstword $(LUAJIT_ARCHES))/root$(LUAJIT_BUILD_PREFIX)/share/luajit-2.1' '$(DEP_DIR)/luajit/share/'
	'$(LIPO)' -create $(patsubst %,'$(DEP_DIR)/luajit-%/root$(LUAJIT_BUILD_PREFIX)/bin/luajit',$(LUAJIT_ARCHES)) -output '$(DEP_DIR)/luajit/bin/luajit'
	'$(LIPO)' -create $(patsubst %,'$(DEP_DIR)/luajit-%/root$(LUAJIT_BUILD_PREFIX)/lib/$(LUAJIT_DYLIB)',$(LUAJIT_ARCHES)) -output '$@!'
	mv -f '$@'{'!',''}

$(INC_DIR) $(LIB_DIR) $(OUT_DIR) $(TMP_DIR) $(TMP_DIR)/$(BUNDLE_NAME).app/Contents $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Frameworks $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/MacOS:
	mkdir -p '$@'

$(LUAJIT_PREFIX)/include/luajit-2.1/%.h: $(LUAJIT_PREFIX)/lib/$(LUAJIT_DYLIB)
	@test -f '$@'

$(INC_DIR)/%.h: $(LUAJIT_PREFIX)/include/luajit-2.1/%.h | $(INC_DIR)
	cp -f '$<' '$@'

$(LUAJIT): $(LUAJIT_PREFIX)/lib/$(LUAJIT_DYLIB)
	@test -x '$@'

$(LIB_DIR)/$(LUAJIT_DYLIB): $(LUAJIT_PREFIX)/lib/$(LUAJIT_DYLIB) | $(LIB_DIR)
	cp -f '$<' '$@!'
	'$(INSTALL_NAME_TOOL)' -id '@rpath/$(LUAJIT_DYLIB)' '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/0: | $(TMP_DIR)
	printf '\0' > '$@'

$(TMP_DIR)/Info.plist: $(SRC_DIR)/Info.plist VERSION | $(TMP_DIR)
	cp -f '$<' '$@!'
	PlistBuddy -c 'Add :CFBundleExecutable string "$(BUNDLE_NAME)"' '$@!'
	PlistBuddy -c 'Add :CFBundleIdentifier string "$(BUNDLE_IDENTIFIER)"' '$@!'
	PlistBuddy -c 'Add :CFBundleName string "$(BUNDLE_NAME)"' '$@!'
	PlistBuddy -c 'Add :NSHumanReadableCopyright string "$(BUNDLE_COPYRIGHT)"' '$@!'
	PlistBuddy -c 'Set :CFBundleShortVersionString "$(VERSION)"' '$@!'
	PlistBuddy -c 'Set :CFBundleVersion "$(VERSION)"' '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/$(BUNDLE_NAME).entitlements: $(SRC_DIR)/entitlements.plist | $(TMP_DIR)
	cp -f '$<' '$@!'
	PlistBuddy -c 'Add :com.apple.application-identifier string "$(APPLICATION_IDENTIFIER)"' '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/EndpointSecurity.i: $(SRC_DIR)/EndpointSecurity.h | $(TMP_DIR)
	'$(CC)' -E -C -isysroot '$(SDK_PATH)' -o'$@' '$<'

# src/cdef.lua turns the preprocessed headers into declarations LuaJIT accepts
# (tmp/cdef.i) and a schema of every es_* type with the message version that
# introduced each field (tmp/schema.lua). It fails if LuaJIT can't parse them.
$(TMP_DIR)/cdef.i: $(TMP_DIR)/EndpointSecurity.i $(SRC_DIR)/cdef.lua $(LUAJIT)
	'$(LUAJIT)' '$(SRC_DIR)/cdef.lua' '$<' '$@!' '$(TMP_DIR)/schema.lua!'
	mv -f '$(TMP_DIR)/schema.lua'{'!',''}
	mv -f '$@'{'!',''}

$(TMP_DIR)/schema.lua: $(TMP_DIR)/cdef.i
	@test -f '$@'

$(TMP_DIR)/cdef.h: $(TMP_DIR)/cdef.i $(TMP_DIR)/0
	cat $(patsubst %,'%',$(subst ','"'"',$^)) | xxd -i -n 'cdef_i' -u | sed -E -e 's/ 0X/ 0x/g' -e 's/([0-9A-F])$$/\1,/g' -e 's/^unsigned char /const char /g' -e '/^unsigned int /d' > '$@'

$(TMP_DIR)/prelude.lua: $(TMP_DIR)/schema.lua $(SRC_DIR)/prelude.lua | $(TMP_DIR)
	cat $(patsubst %,'%',$(subst ','"'"',$^)) > '$@'

$(TMP_DIR)/prelude.luac: $(TMP_DIR)/prelude.lua $(LUAJIT) | $(TMP_DIR)
	'$(LUAJIT)' -b '$<' '$@'

# Unit tests of the Lua bindings against synthetic es_message_t values: no
# Endpoint Security entitlement, root or signature needed. tests/harness.c
# stands in for the libEndpointSecurity functions the prelude calls, so it
# doesn't link the framework. MOONES_EXEC picks a slice, e.g. "arch -x86_64".
$(TMP_DIR)/moones-test: tests/harness.c $(SRC_DIR)/lua.h $(SRC_DIR)/lua.c $(TMP_DIR)/cdef.h $(TMP_DIR)/prelude.h $(LIB_DIR)/$(LUAJIT_DYLIB) $(INC_DIR)/lualib.h $(INC_DIR)/luajit.h $(INC_DIR)/luaconf.h $(INC_DIR)/lua.h $(INC_DIR)/lauxlib.h | $(TMP_DIR)
	'$(CC)' -I'$(INC_DIR)' -I'$(TMP_DIR)' -L'$(LIB_DIR)' -O'1' -g -W'all' -W'error' -W'extra' -W'pedantic' $(patsubst %,-arch '%',$(ARCHES)) -isysroot '$(SDK_PATH)' -l'luajit-5.1.2' -mmacosx-version-min='$(MACOSX_DEPLOYMENT_TARGET)' -Wl,-rpath,'$(abspath $(LIB_DIR))' $(EXTRA_CFLAGS) -o'$@' $(patsubst %,'%',$(subst ','"'"',$(filter %.c,$^)))

unit-test: $(TMP_DIR)/moones-test
	$(MOONES_EXEC) '$(TMP_DIR)/moones-test' tests/unit
.PHONY: unit-test

$(TMP_DIR)/prelude.h: $(TMP_DIR)/prelude.luac
	xxd -i -n 'prelude_luac' -u '$^' | sed -E -e 's/ 0X/ 0x/g' -e 's/([0-9A-F])$$/\1,/g' -e 's/^unsigned char /const char /g' -e '/^unsigned int /d' > '$@'

$(SRC_DIR)/lua.c: $(TMP_DIR)/cdef.h $(TMP_DIR)/prelude.h
	touch '$@'

$(TMP_DIR)/$(BUNDLE_NAME): $(SRC_DIR)/main.c $(SRC_DIR)/lua.h $(SRC_DIR)/lua.c $(SRC_DIR)/defer.h $(TMP_DIR)/cdef.h $(TMP_DIR)/prelude.h $(LIB_DIR)/$(LUAJIT_DYLIB) $(INC_DIR)/lualib.h $(INC_DIR)/luajit.h $(INC_DIR)/luaconf.h $(INC_DIR)/lua.h $(INC_DIR)/lauxlib.h $(TMP_DIR)/$(BUNDLE_NAME).entitlements | $(TMP_DIR)
	'$(CC)' -I'$(INC_DIR)' -I'$(TMP_DIR)' -L'$(LIB_DIR)' -O'2' -W'all' -W'error' -W'extra' -W'pedantic' $(patsubst %,-arch '%',$(ARCHES)) -isysroot '$(SDK_PATH)' -l'luajit-5.1.2' -l'EndpointSecurity' -mmacosx-version-min='$(MACOSX_DEPLOYMENT_TARGET)' $(EXTRA_CFLAGS) -o'$@!' $(patsubst %,'%',$(subst ','"'"',$(filter %.c,$^)))
	'$(CODESIGN)' -s '$(SIGNING_IDENTITY)' $(ENTITLEMENTS_FLAGS) $(TIMESTAMP_FLAGS) -o 'runtime' --runtime-version '$(MACOSX_DEPLOYMENT_TARGET)' -f '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/$(LUAJIT_DYLIB): $(LIB_DIR)/$(LUAJIT_DYLIB) | $(TMP_DIR)
	cp -f '$<' '$@!'
	'$(CODESIGN)' -s '$(SIGNING_IDENTITY)' $(TIMESTAMP_FLAGS) -o 'runtime' -f '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Info.plist: $(TMP_DIR)/Info.plist | $(TMP_DIR)/$(BUNDLE_NAME).app/Contents
	cp -f '$<' '$@'

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/embedded.provisionprofile: $(SRC_DIR)/embedded.provisionprofile | $(TMP_DIR)/$(BUNDLE_NAME).app/Contents
	cp -f '$<' '$@'

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Frameworks/$(LUAJIT_DYLIB): $(TMP_DIR)/$(LUAJIT_DYLIB) | $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Frameworks
	cp -f '$<' '$@'

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/MacOS/$(BUNDLE_NAME): $(TMP_DIR)/$(BUNDLE_NAME) $(TMP_DIR)/$(BUNDLE_NAME).entitlements | $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/MacOS
	cp -f '$<' '$@!'
	'$(INSTALL_NAME_TOOL)' -add_rpath '@loader_path/../Frameworks' '$@!'
	'$(CODESIGN)' -s '$(SIGNING_IDENTITY)' $(ENTITLEMENTS_FLAGS) $(TIMESTAMP_FLAGS) -o 'runtime' --runtime-version '$(MACOSX_DEPLOYMENT_TARGET)' -f '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/_CodeSignature/CodeResources: $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Info.plist $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/embedded.provisionprofile $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/Frameworks/$(LUAJIT_DYLIB) $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/MacOS/$(BUNDLE_NAME) $(TMP_DIR)/$(BUNDLE_NAME).entitlements
	'$(CODESIGN)' -s '$(SIGNING_IDENTITY)' $(ENTITLEMENTS_FLAGS) $(TIMESTAMP_FLAGS) -o 'runtime' --runtime-version '$(MACOSX_DEPLOYMENT_TARGET)' -f '$(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $@))))))'

ifeq ($(NOTARIZE),)
$(OUT_DIR)/$(BUNDLE_NAME).app: $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/_CodeSignature/CodeResources | $(OUT_DIR)
	rm -Rf '$@'
	cp -af '$(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $<))))))' '$@'
else
$(TMP_DIR)/$(BUNDLE_NAME).zip: $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/_CodeSignature/CodeResources
	ditto -c -k --keepParent --sequesterRsrc '$(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $<))))))' '$@'

$(TMP_DIR)/$(BUNDLE_NAME).app/Contents/CodeResources: $(TMP_DIR)/$(BUNDLE_NAME).zip
	'$(NOTARYTOOL)' submit -p '$(KEYCHAIN_PROFILE)' --wait '$<'
	'$(STAPLER)' staple '$(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $@))))'

$(OUT_DIR)/$(BUNDLE_NAME).app: $(TMP_DIR)/$(BUNDLE_NAME).app/Contents/CodeResources | $(OUT_DIR)
	rm -Rf '$@'
	cp -af '$(patsubst %/,%,$(dir $(patsubst %/,%,$(dir $<))))' '$@'
endif

# Installer package that puts the app in /Applications. It is signed only when
# INSTALLER_IDENTITY is set, and notarized only when it is signed and
# NOTARIZE=1.
$(TMP_DIR)/pkgroot/$(BUNDLE_NAME).app: $(OUT_DIR)/$(BUNDLE_NAME).app
	rm -Rf '$(TMP_DIR)/pkgroot'
	mkdir -p '$(TMP_DIR)/pkgroot'
	ditto '$<' '$@'

$(TMP_DIR)/component.plist: $(TMP_DIR)/pkgroot/$(BUNDLE_NAME).app
	pkgbuild --analyze --root '$(TMP_DIR)/pkgroot' '$@!'
	PlistBuddy -c 'Set :0:BundleIsRelocatable false' '$@!'
	PlistBuddy -c 'Set :0:BundleIsVersionChecked false' '$@!'
	mv -f '$@'{'!',''}

$(TMP_DIR)/component.pkg: $(TMP_DIR)/pkgroot/$(BUNDLE_NAME).app $(TMP_DIR)/component.plist
	pkgbuild --root '$(TMP_DIR)/pkgroot' --component-plist '$(TMP_DIR)/component.plist' --identifier '$(PKG_IDENTIFIER)' --version '$(VERSION)' --install-location '/Applications' '$@'

$(PKG): $(TMP_DIR)/component.pkg | $(OUT_DIR)
	productbuild --identifier '$(PKG_IDENTIFIER)' --version '$(VERSION)' --package '$<' $(if $(INSTALLER_IDENTITY),--sign '$(INSTALLER_IDENTITY)' --timestamp) '$@!'
ifneq ($(NOTARIZE),)
ifneq ($(INSTALLER_IDENTITY),)
	'$(NOTARYTOOL)' submit -p '$(KEYCHAIN_PROFILE)' --wait '$@!'
	'$(STAPLER)' staple '$@!'
endif
endif
	mv -f '$@'{'!',''}

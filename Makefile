# Root-My-Pixel Payloads Makefile
# Builds the CVE-2026-43499 exploit payload for Google Pixel devices.

API ?= 35
TARGET ?= frankel-CP2A.260705.006
OUTDIR ?= build/$(TARGET)

TARGET_HEADER := src/targets/$(TARGET)/target.h
TARGET_INCLUDE := targets/$(TARGET)/target.h
TARGET_CC := $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(shell uname -s | tr A-Z a-z)-x86_64/bin/aarch64-linux-android$(API)-clang

ifeq ($(wildcard $(TARGET_CC)),)
$(error set ANDROID_NDK_HOME to an Android NDK containing $(TARGET_CC))
endif

# Output binaries
APP_PRELOAD := $(OUTDIR)/cve-2026-43499-app.so
APP_RELEASE := $(OUTDIR)/cve-2026-43499-app.release.so
ROOT_HELPER := $(OUTDIR)/cve-2026-43499-root

# ---------------------------------------------------------------------------
# Kernel-family split — DO NOT mix the two source sets.
#
# android15-6.6 targets (mustang/rango/...) compile the PROVEN pre-6.1
# baseline under src/ (slide.c, pselect main route, pre61 kernelsnitch).
# This set is FROZEN: any 6.1 change must go under src/61/, otherwise the
# 6.6 binary drifts from the tested baseline (regression observed 2026-08-10
# when the tokay/6.1 pselect-route rewrite in fops.c broke mustang).
#
# android14-6.1 targets (husky/tegu/lynx/...) compile src/61/* (slide61.c,
# TCP main route, rounded futex_hash) + the mirrored shared TUs that must
# live in src/61/ so their #include "common.h" resolves to src/61/common.h.
#
# android16-6.12 targets (grizzly, cubs, kodiak, yogi) compile src/612/* (slide612.c, NESTED
# rt_mutex_waiter, KCFI/PXN-safe data-only route).
# ---------------------------------------------------------------------------
sixone-targets := tangorpro-BP1A.250305.020.T2 tangorpro-BP2A.250705.008 tangorpro-BP3A.250905.014.A1 tangorpro-BP4A.251205.006 tangorpro-CP1A.260305.018 felix-BP1A.250305.019 felix-BP1A.250405.007.B1 felix-BP2A.250705.008 felix-BP3A.250905.014 felix-BP4A.251205.006 felix-CP1A.260305.018 raven-BP1A.250305.019 raven-BP1A.250405.007 raven-BP2A.250605.031.A2 raven-BP3A.250905.014 raven-BP4A.251205.006 raven-CP1A.260305.018 oriole-BP1A.250305.019 oriole-BP1A.250405.007 oriole-BP2A.250605.031.A2 oriole-BP3A.250905.014 oriole-BP4A.251205.006 oriole-CP1A.260305.018 bluejay-BP2A.250705.008 bluejay-BP3A.250905.014 bluejay-BP4A.251205.006 panther-BP1A.250305.019 panther-BP1A.250405.007.B1 panther-BP3A.250905.014 panther-BP4A.251205.006 panther-CP1A.260305.018 cheetah-BP1A.250305.019 cheetah-BP1A.250405.007.B1 cheetah-BP2A.250705.008 cheetah-BP3A.250905.014 cheetah-BP4A.251205.006 cheetah-CP1A.260305.018 lynx-BP1A.250305.019 lynx-BP1A.250405.007.B1 lynx-BP2A.250705.008 lynx-BP3A.250905.014 lynx-BP4A.260205.001 lynx-CP1A.260305.018 shiba-BP1A.250305.019 shiba-BP1A.250405.007.B1 shiba-BP2A.250705.008 shiba-BP3A.250905.014 shiba-BP4A.251205.006 shiba-CP1A.260305.018 husky-BP1A.250305.019 husky-BP1A.250405.007.B1 husky-BP2A.250705.008 husky-BP3A.250905.014 husky-BP4A.251205.006 husky-CP1A.260305.018 akita-BP1A.250305.019 akita-BP1A.250405.007.B1 akita-BP2A.250705.008 akita-BP3A.250905.014 akita-BP4A.251205.006 akita-CP1A.260305.018 tegu-BD4A.240925.111 tegu-BD4A.250405.003 tegu-BP2A.250705.008 tegu-BP3A.250905.014 tegu-BP4A.251205.006 tegu-CP1A.260305.018 comet-AD1A.240530.030 comet-AD1A.240530.047 comet-AP3A.241005.015 comet-AP3A.241105.008 comet-AP4A.241205.013 comet-AP4A.250205.002 comet-BP1A.250305.020 comet-BP1A.250405.007 comet-BP2A.250705.008 comet-BP3A.250905.014 comet-BP4A.251205.006 comet-CP1A.260305.018 caiman-AD1A.240530.030 caiman-AD1A.240530.047 caiman-AP3A.241005.015 caiman-AP3A.241105.008 caiman-AP4A.241205.013 caiman-AP4A.250205.002 caiman-BP1A.250305.020 caiman-BP1A.250405.007 caiman-BP2A.250805.005 caiman-BP3A.250905.014 caiman-BP4A.251205.006 caiman-CP1A.260305.018 tokay-AD1A.240530.030 tokay-AP3A.241005.015 tokay-AP3A.241105.008 tokay-AP4A.241205.013 tokay-AP4A.250205.002 tokay-BP1A.250305.020 tokay-BP1A.250405.007 tokay-BP2A.250705.008 tokay-BP3A.250905.014 tokay-BP4A.251205.006 tokay-CP1A.260305.018 komodo-AD1A.240530.030 komodo-AD1A.240530.047 komodo-AP3A.241005.015 komodo-AP3A.241105.008 komodo-AP4A.241205.013 komodo-AP4A.250205.002 komodo-BP1A.250305.020 komodo-BP1A.250405.007 komodo-BP2A.250705.008 komodo-BP3A.250905.014 komodo-BP4A.251205.006 komodo-CP1A.260305.018 stallion-BD6A.251031.001.A4 stallion-CP1A.260305.018 stallion-CP2A.260805.005 raven-CP2A.260705.006 oriole-CP2A.260705.006 bluejay-CP1A.260405.005 bluejay-CP2A.260705.006 shiba-CP2A.260705.006 husky-CP2A.260705.006 tokay-CP2A.260705.006 tokay-AD1A.240905.004 komodo-CP2A.260705.006 tegu-CP2A.260705.006 lynx-CP2A.260705.006 panther-CP2A.260705.006 panther-BP2A.250705.008 cheetah-CP2A.260705.006 comet-CP2A.260705.006 akita-CP2A.260805.005 caiman-CP2A.260705.006 tangorpro-BP1A.250405.007 tangorpro-CP2A.260705.006 felix-CP2A.260605.012
sixtwelve-targets := cubs-CD1A.260714.001.A9 cubs-CD1A.261005.003 grizzly-CD1A.260714.001.A9 grizzly-CD1A.261005.003 kodiak-CD1A.260714.001.A9 kodiak-CD1A.261005.003 yogi-CD1A.260714.001.A9 yogi-CD1A.261005.003 grizzly-CD1A.260618.001.C2 cubs-CD1A.260618.001.C2 kodiak-CD1A.260618.001.C2 yogi-CD1A.260618.001.C3
ifneq ($(filter $(TARGET),$(sixone-targets)),)
SLIDE_SRC := src/61/slide61.c
APP_PRELOAD_SRCS := \
  src/61/main.c \
  src/61/util.c \
  $(SLIDE_SRC) \
  src/61/fops.c \
  src/61/pipe.c \
  src/61/root.c \
  src/61/preload.c
COMMON_INC := -Isrc/61 -Isrc
COMMON_DEPS := src/61/common.h src/61/kernelsnitch/*.h
else ifneq ($(filter $(TARGET),$(sixtwelve-targets)),)
SLIDE_SRC := src/612/slide612.c
APP_PRELOAD_SRCS := \
  src/612/main.c \
  src/612/util.c \
  $(SLIDE_SRC) \
  src/612/fops.c \
  src/612/pipe.c \
  src/612/root.c \
  src/612/preload.c
COMMON_INC := -Isrc/612 -Isrc
COMMON_DEPS := src/612/common.h src/612/kernelsnitch/*.h
else
SLIDE_SRC := src/slide.c
APP_PRELOAD_SRCS := \
  src/main.c \
  src/util.c \
  $(SLIDE_SRC) \
  src/fops.c \
  src/pipe.c \
  src/root.c \
  src/preload.c
COMMON_INC := -Isrc
COMMON_DEPS := src/common.h src/kernelsnitch/*.h
endif

COMMON_CFLAGS := \
  -O2 -g0 -Wall -Wextra \
  -Wno-unused-parameter -Wno-sign-compare \
  $(COMMON_INC) -DTARGET_HEADER='"$(TARGET_INCLUDE)"' -DTARGET_CONFIG_H='"$(TARGET_INCLUDE)"'

.DEFAULT_GOAL := all

.PHONY: all clean info release

all: $(APP_PRELOAD) $(ROOT_HELPER)

release: $(APP_RELEASE)

$(OUTDIR):
	mkdir -p $@

$(ROOT_HELPER): src/su_daemon.c src/result.h | $(OUTDIR)
	$(TARGET_CC) -fPIE -pie -O2 -g0 -Wall -Wextra $< -ldl -o $@

$(APP_PRELOAD): $(APP_PRELOAD_SRCS) $(TARGET_HEADER) src/offset.h $(COMMON_DEPS) | $(OUTDIR)
	$(TARGET_CC) -DAPP_PAYLOAD=1 -fPIC $(COMMON_CFLAGS) $(APP_PRELOAD_SRCS) \
	  -shared -pthread -o $@

$(APP_RELEASE): $(APP_PRELOAD_SRCS) $(TARGET_HEADER) src/offset.h $(COMMON_DEPS) | $(OUTDIR)
	$(TARGET_CC) -DAPP_PAYLOAD=1 -fPIC -Oz -g0 \
	  -fno-unwind-tables -fno-asynchronous-unwind-tables \
	  -ffunction-sections -fdata-sections \
	  -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
	  $(COMMON_INC) -DTARGET_HEADER='"$(TARGET_INCLUDE)"' -DTARGET_CONFIG_H='"$(TARGET_INCLUDE)"' \
	  $(APP_PRELOAD_SRCS) -shared -pthread \
	  -Wl,--gc-sections -Wl,--icf=all -s -o $@

info:
	@echo "TARGET=$(TARGET)"
	@echo "TARGET_CC=$(TARGET_CC)"
	@echo "OUTDIR=$(OUTDIR)"

clean:
	rm -rf $(OUTDIR)

# ---------------------------------------------------------------------------
# CVE-2026-98260 standalone payloads (Pixel 8/9/10/11 families).
# These are static PIE executables, not dlopen() constructors.  They talk to
# the helper through --run-standalone and install the embedded su daemon from
# the worker's root context.
# ---------------------------------------------------------------------------
PIXEL_TIMER_OUT := build/98260
PIXEL_TIMER_COMMON_DEPS := src/98260/timer.c src/98260/pixel_main.inc \
  src/98260/rmp_embedded_su.inc src/98260/result.h src/98260/offsets.h \
  src/98260/offsets_pixel9.h src/98260/offsets_pixel10.h \
  src/98260/offsets_pixel11.h src/98260/offsets_stallion.h
PIXEL_TIMER_CFLAGS := -O2 -std=gnu11 -static -Wall -Wextra \
  -Wno-unused-parameter -ffunction-sections -fdata-sections \
  -Wl,--gc-sections -Isrc/98260 -Isrc

$(PIXEL_TIMER_OUT)/libtimer_husky.so: $(PIXEL_TIMER_COMMON_DEPS) | $(PIXEL_TIMER_OUT)
	$(TARGET_CC) $(PIXEL_TIMER_CFLAGS) src/98260/timer.c -o $@

$(PIXEL_TIMER_OUT)/libtimer_pixel9.so: $(PIXEL_TIMER_COMMON_DEPS) | $(PIXEL_TIMER_OUT)
	$(TARGET_CC) -DPIXEL_PROFILE_PIXEL9 $(PIXEL_TIMER_CFLAGS) src/98260/timer.c -o $@

$(PIXEL_TIMER_OUT)/libtimer_stallion.so: $(PIXEL_TIMER_COMMON_DEPS) | $(PIXEL_TIMER_OUT)
	$(TARGET_CC) -DPIXEL_PROFILE_STALLION $(PIXEL_TIMER_CFLAGS) src/98260/timer.c -o $@

$(PIXEL_TIMER_OUT)/libtimer_pixel10.so: $(PIXEL_TIMER_COMMON_DEPS) | $(PIXEL_TIMER_OUT)
	$(TARGET_CC) -DPIXEL_PROFILE_PIXEL10 $(PIXEL_TIMER_CFLAGS) src/98260/timer.c -o $@

$(PIXEL_TIMER_OUT)/libtimer_pixel11.so: $(PIXEL_TIMER_COMMON_DEPS) | $(PIXEL_TIMER_OUT)
	$(TARGET_CC) -DPIXEL_PROFILE_PIXEL11 $(PIXEL_TIMER_CFLAGS) src/98260/timer.c -o $@

$(PIXEL_TIMER_OUT):
	mkdir -p $@

.PHONY: pixel-timer-98260
pixel-timer-98260: $(PIXEL_TIMER_OUT)/libtimer_husky.so \
  $(PIXEL_TIMER_OUT)/libtimer_pixel9.so \
  $(PIXEL_TIMER_OUT)/libtimer_stallion.so \
  $(PIXEL_TIMER_OUT)/libtimer_pixel10.so \
  $(PIXEL_TIMER_OUT)/libtimer_pixel11.so

# Convenience targets for common Pixel models
pixel11:
	$(MAKE) TARGET=cubs-CD1A.260618.001.C2
	$(MAKE) TARGET=cubs-CD1A.260714.001.A9
	$(MAKE) TARGET=cubs-CD1A.261005.003

pixel11pro:
	$(MAKE) TARGET=grizzly-CD1A.260618.001.C2
	$(MAKE) TARGET=grizzly-CD1A.260714.001.A9
	$(MAKE) TARGET=grizzly-CD1A.261005.003

pixel11proxl:
	$(MAKE) TARGET=kodiak-CD1A.260618.001.C2
	$(MAKE) TARGET=kodiak-CD1A.260714.001.A9
	$(MAKE) TARGET=kodiak-CD1A.261005.003

pixel11profold:
	$(MAKE) TARGET=yogi-CD1A.260618.001.C3
	$(MAKE) TARGET=yogi-CD1A.260714.001.A9
	$(MAKE) TARGET=yogi-CD1A.261005.003

pixel10a:
	$(MAKE) TARGET=stallion-BD6A.251031.001.A4
	$(MAKE) TARGET=stallion-CP1A.260305.018
	$(MAKE) TARGET=stallion-CP2A.260805.005

pixel10profold:
	$(MAKE) TARGET=rango-BD3A.250808.001
	$(MAKE) TARGET=rango-BP4A.251205.006
	$(MAKE) TARGET=rango-CP1A.260305.018
	$(MAKE) TARGET=rango-CP2A.260705.006
	$(MAKE) TARGET=rango-CP2A.260805.005

pixel10pro:
	$(MAKE) TARGET=blazer-BD1A.250702.001
	$(MAKE) TARGET=blazer-BD3A.250721.001
	$(MAKE) TARGET=blazer-BP4A.251205.006
	$(MAKE) TARGET=blazer-CP1A.260305.018
	$(MAKE) TARGET=blazer-CP2A.260705.006
	$(MAKE) TARGET=blazer-CP2A.260805.005

pixel10:
	$(MAKE) TARGET=frankel-BD1A.250702.001
	$(MAKE) TARGET=frankel-BD3A.250721.001
	$(MAKE) TARGET=frankel-BP4A.251205.006
	$(MAKE) TARGET=frankel-CP1A.260305.018
	$(MAKE) TARGET=frankel-CP2A.260705.006
	$(MAKE) TARGET=frankel-CP2A.260805.005

pixel10proxl:
	$(MAKE) TARGET=mustang-BD1A.250702.001
	$(MAKE) TARGET=mustang-BD3A.250721.001
	$(MAKE) TARGET=mustang-BP4A.251205.006
	$(MAKE) TARGET=mustang-CP1A.260305.018
	$(MAKE) TARGET=mustang-CP2A.260705.006
	$(MAKE) TARGET=mustang-CP2A.260805.005

pixel9profold:
	$(MAKE) TARGET=comet-CP2A.260705.006

pixel9pro:
	$(MAKE) TARGET=caiman-CP2A.260705.006

pixel9proxl:
	$(MAKE) TARGET=komodo-CP2A.260705.006

pixel9:
	$(MAKE) TARGET=tokay-CP2A.260705.006
	$(MAKE) TARGET=tokay-AD1A.240905.004

pixel8pro:
	$(MAKE) TARGET=husky-CP2A.260705.006

pixel8:
	$(MAKE) TARGET=shiba-CP2A.260705.006

pixel8a:
	$(MAKE) TARGET=akita-CP2A.260805.005

pixel7a:
	$(MAKE) TARGET=lynx-CP2A.260705.006

pixel7pro:
	$(MAKE) TARGET=cheetah-CP2A.260705.006

pixel7:
	$(MAKE) TARGET=panther-CP2A.260705.006
	$(MAKE) TARGET=panther-BP2A.250705.008

pixel6a:
	$(MAKE) TARGET=bluejay-CP1A.260405.005
	$(MAKE) TARGET=bluejay-CP2A.260705.006

pixel6:
	$(MAKE) TARGET=oriole-CP2A.260705.006

pixel6pro:
	$(MAKE) TARGET=raven-CP2A.260705.006

pixelfold:
	$(MAKE) TARGET=felix-CP2A.260605.012

pixeltablet:
	$(MAKE) TARGET=tangorpro-BP1A.250405.007
	$(MAKE) TARGET=komodo-AD1A.240530.030
	$(MAKE) TARGET=komodo-AD1A.240530.047
	$(MAKE) TARGET=komodo-AP3A.241005.015
	$(MAKE) TARGET=komodo-AP3A.241105.008
	$(MAKE) TARGET=komodo-AP4A.241205.013
	$(MAKE) TARGET=komodo-AP4A.250205.002
	$(MAKE) TARGET=komodo-BP1A.250305.020
	$(MAKE) TARGET=komodo-BP1A.250405.007
	$(MAKE) TARGET=komodo-BP2A.250705.008
	$(MAKE) TARGET=komodo-BP3A.250905.014
	$(MAKE) TARGET=komodo-BP4A.251205.006
	$(MAKE) TARGET=komodo-CP1A.260305.018
	$(MAKE) TARGET=tokay-AD1A.240530.030
	$(MAKE) TARGET=tokay-AP3A.241005.015
	$(MAKE) TARGET=tokay-AP3A.241105.008
	$(MAKE) TARGET=tokay-AP4A.241205.013
	$(MAKE) TARGET=tokay-AP4A.250205.002
	$(MAKE) TARGET=tokay-BP1A.250305.020
	$(MAKE) TARGET=tokay-BP1A.250405.007
	$(MAKE) TARGET=tokay-BP2A.250705.008
	$(MAKE) TARGET=tokay-BP3A.250905.014
	$(MAKE) TARGET=tokay-BP4A.251205.006
	$(MAKE) TARGET=tokay-CP1A.260305.018
	$(MAKE) TARGET=caiman-AD1A.240530.030
	$(MAKE) TARGET=caiman-AD1A.240530.047
	$(MAKE) TARGET=caiman-AP3A.241005.015
	$(MAKE) TARGET=caiman-AP3A.241105.008
	$(MAKE) TARGET=caiman-AP4A.241205.013
	$(MAKE) TARGET=caiman-AP4A.250205.002
	$(MAKE) TARGET=caiman-BP1A.250305.020
	$(MAKE) TARGET=caiman-BP1A.250405.007
	$(MAKE) TARGET=caiman-BP2A.250805.005
	$(MAKE) TARGET=caiman-BP3A.250905.014
	$(MAKE) TARGET=caiman-BP4A.251205.006
	$(MAKE) TARGET=caiman-CP1A.260305.018
	$(MAKE) TARGET=comet-AD1A.240530.030
	$(MAKE) TARGET=comet-AD1A.240530.047
	$(MAKE) TARGET=comet-AP3A.241005.015
	$(MAKE) TARGET=comet-AP3A.241105.008
	$(MAKE) TARGET=comet-AP4A.241205.013
	$(MAKE) TARGET=comet-AP4A.250205.002
	$(MAKE) TARGET=comet-BP1A.250305.020
	$(MAKE) TARGET=comet-BP1A.250405.007
	$(MAKE) TARGET=comet-BP2A.250705.008
	$(MAKE) TARGET=comet-BP3A.250905.014
	$(MAKE) TARGET=comet-BP4A.251205.006
	$(MAKE) TARGET=comet-CP1A.260305.018
	$(MAKE) TARGET=akita-BP1A.250305.019
	$(MAKE) TARGET=akita-BP1A.250405.007.B1
	$(MAKE) TARGET=akita-BP2A.250705.008
	$(MAKE) TARGET=akita-BP3A.250905.014
	$(MAKE) TARGET=akita-BP4A.251205.006
	$(MAKE) TARGET=akita-CP1A.260305.018
	$(MAKE) TARGET=husky-BP1A.250305.019
	$(MAKE) TARGET=husky-BP1A.250405.007.B1
	$(MAKE) TARGET=husky-BP2A.250705.008
	$(MAKE) TARGET=husky-BP3A.250905.014
	$(MAKE) TARGET=husky-BP4A.251205.006
	$(MAKE) TARGET=husky-CP1A.260305.018
	$(MAKE) TARGET=shiba-BP1A.250305.019
	$(MAKE) TARGET=shiba-BP1A.250405.007.B1
	$(MAKE) TARGET=shiba-BP2A.250705.008
	$(MAKE) TARGET=shiba-BP3A.250905.014
	$(MAKE) TARGET=shiba-BP4A.251205.006
	$(MAKE) TARGET=shiba-CP1A.260305.018
	$(MAKE) TARGET=lynx-BP1A.250305.019
	$(MAKE) TARGET=lynx-BP1A.250405.007.B1
	$(MAKE) TARGET=lynx-BP2A.250705.008
	$(MAKE) TARGET=lynx-BP3A.250905.014
	$(MAKE) TARGET=lynx-BP4A.260205.001
	$(MAKE) TARGET=lynx-CP1A.260305.018
	$(MAKE) TARGET=cheetah-BP1A.250305.019
	$(MAKE) TARGET=cheetah-BP1A.250405.007.B1
	$(MAKE) TARGET=cheetah-BP2A.250705.008
	$(MAKE) TARGET=cheetah-BP3A.250905.014
	$(MAKE) TARGET=cheetah-BP4A.251205.006
	$(MAKE) TARGET=cheetah-CP1A.260305.018
	$(MAKE) TARGET=panther-BP1A.250305.019
	$(MAKE) TARGET=panther-BP1A.250405.007.B1
	$(MAKE) TARGET=panther-BP3A.250905.014
	$(MAKE) TARGET=panther-BP4A.251205.006
	$(MAKE) TARGET=panther-CP1A.260305.018
	$(MAKE) TARGET=bluejay-BP2A.250705.008
	$(MAKE) TARGET=bluejay-BP3A.250905.014
	$(MAKE) TARGET=bluejay-BP4A.251205.006
	$(MAKE) TARGET=oriole-BP1A.250305.019
	$(MAKE) TARGET=oriole-BP1A.250405.007
	$(MAKE) TARGET=oriole-BP2A.250605.031.A2
	$(MAKE) TARGET=oriole-BP3A.250905.014
	$(MAKE) TARGET=oriole-BP4A.251205.006
	$(MAKE) TARGET=oriole-CP1A.260305.018
	$(MAKE) TARGET=raven-BP1A.250305.019
	$(MAKE) TARGET=raven-BP1A.250405.007
	$(MAKE) TARGET=raven-BP2A.250605.031.A2
	$(MAKE) TARGET=raven-BP3A.250905.014
	$(MAKE) TARGET=raven-BP4A.251205.006
	$(MAKE) TARGET=raven-CP1A.260305.018
	$(MAKE) TARGET=felix-BP1A.250305.019
	$(MAKE) TARGET=felix-BP1A.250405.007.B1
	$(MAKE) TARGET=felix-BP2A.250705.008
	$(MAKE) TARGET=felix-BP3A.250905.014
	$(MAKE) TARGET=felix-BP4A.251205.006
	$(MAKE) TARGET=felix-CP1A.260305.018
	$(MAKE) TARGET=tangorpro-BP1A.250305.020.T2
	$(MAKE) TARGET=tangorpro-BP2A.250705.008
	$(MAKE) TARGET=tangorpro-BP3A.250905.014.A1
	$(MAKE) TARGET=tangorpro-BP4A.251205.006
	$(MAKE) TARGET=tangorpro-CP1A.260305.018
	$(MAKE) TARGET=tangorpro-CP2A.260705.006
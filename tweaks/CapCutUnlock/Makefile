TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = CapCut

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = CapCutUnlock
CapCutUnlock_FILES = Tweak.x
CapCutUnlock_CFLAGS = -fobjc-arc -O2 -Wno-deprecated-declarations
CapCutUnlock_FRAMEWORKS = Foundation UIKit StoreKit
CapCutUnlock_PRIVATE_FRAMEWORKS =

include $(THEOS_MAKE_PATH)/tweak.mk

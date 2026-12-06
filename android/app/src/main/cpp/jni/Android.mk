# Собирается ndk-build в CI: сначала hev-socks5-tunnel, затем наш JNI-мост.
LOCAL_PATH := $(call my-dir)

# Исходники hev-socks5-tunnel и его зависимости (yaml, lwip, hev-task-system)
# CI клонирует их в jni/hev.
include $(LOCAL_PATH)/hev/Android.mk

include $(CLEAR_VARS)
LOCAL_MODULE := haswelltunnel
LOCAL_SRC_FILES := tunnel_jni.c
LOCAL_SHARED_LIBRARIES := hev-socks5-tunnel
LOCAL_LDLIBS := -llog
include $(BUILD_SHARED_LIBRARY)

# Собирается ndk-build в CI: сначала hev-socks5-tunnel, затем наш JNI-мост.
MY_PATH := $(call my-dir)

# Исходники hev-socks5-tunnel и его зависимости (yaml, lwip, hev-task-system).
# CI клонирует репозиторий в jni/hev (символическая ссылка).
include $(MY_PATH)/hev/Android.mk

LOCAL_PATH := $(MY_PATH)

include $(CLEAR_VARS)
LOCAL_MODULE := haswelltunnel
LOCAL_SRC_FILES := tunnel_jni.c
LOCAL_C_INCLUDES := $(MY_PATH)/hev/src
LOCAL_SHARED_LIBRARIES := hev-socks5-tunnel
include $(BUILD_SHARED_LIBRARY)

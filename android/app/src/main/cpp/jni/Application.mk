APP_OPTIM := release
APP_PLATFORM := android-24
APP_ABI := arm64-v8a armeabi-v7a x86_64
APP_CFLAGS := -O3
NDK_TOOLCHAIN_VERSION := clang
# Без C++ STL: он тут не нужен, всё на C
APP_STL := none
# Собираем только нужные модули (иначе он же соберёт консольный бинарник)
APP_MODULES := haswelltunnel hev-socks5-tunnel

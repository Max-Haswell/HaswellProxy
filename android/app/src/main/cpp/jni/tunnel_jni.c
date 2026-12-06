/*
 * tunnel_jni.c — мост Kotlin → hev-socks5-tunnel.
 *
 * Второй аргумент hev_socks5_tunnel_main_from_str — файловый дескриптор TUN,
 * который Android выдал через VpnService.Builder.establish().
 */

#include <jni.h>
#include <stddef.h>

#include "hev/src/hev-main.h"

JNIEXPORT jint JNICALL
Java_ru_haswell_proxyclient_NativeBridge_start(JNIEnv *env, jclass clazz,
                                               jbyteArray config, jint tun_fd)
{
    jsize len;
    jbyte *buf;
    int rc;

    (void) clazz;

    if (config == NULL)
        return -1;

    len = (*env)->GetArrayLength(env, config);
    buf = (*env)->GetByteArrayElements(env, config, NULL);
    if (buf == NULL)
        return -1;

    rc = hev_socks5_tunnel_main_from_str((const unsigned char *) buf,
                                         (unsigned int) len, (int) tun_fd);

    (*env)->ReleaseByteArrayElements(env, config, buf, JNI_ABORT);
    return (jint) rc;
}

JNIEXPORT void JNICALL
Java_ru_haswell_proxyclient_NativeBridge_stop(JNIEnv *env, jclass clazz)
{
    (void) env;
    (void) clazz;
    hev_socks5_tunnel_quit();
}

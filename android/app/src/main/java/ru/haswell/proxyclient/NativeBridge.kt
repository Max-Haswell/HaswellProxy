package ru.haswell.proxyclient

/**
 * Мост к hev-socks5-tunnel (C).
 * Библиотеки libhev-socks5-tunnel.so и libhaswelltunnel.so кладёт сборка.
 */
object NativeBridge {
    @Volatile
    private var loaded = false

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        loaded = try {
            System.loadLibrary("hev-socks5-tunnel")
            System.loadLibrary("haswelltunnel")
            true
        } catch (t: Throwable) {
            false
        }
        return loaded
    }

    /** Блокирующий вызов: работает, пока не вызовут stop(). */
    external fun start(config: ByteArray, tunFd: Int): Int

    external fun stop()
}

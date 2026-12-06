package ru.haswell.proxyclient

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TunnelService — VPN-сервис: забирает трафик телефона и отдаёт его
 * в hev-socks5-tunnel, который отправляет всё на наш прокси (компьютер),
 * а тот уже гонит трафик через сервер Amnezia.
 */
class TunnelService : VpnService() {

    companion object {
        const val ACTION_START = "ru.haswell.proxyclient.START"
        const val ACTION_STOP = "ru.haswell.proxyclient.STOP"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_APPS = "apps"
        const val CHANNEL_ID = "haswell-vpn"
        const val NOTIFICATION_ID = 4191

        @Volatile
        var running = false
            private set

        var listener: ((String) -> Unit)? = null

        fun emit(message: String) {
            listener?.invoke(message)
            android.util.Log.i("HaswellProxy", message)
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private val stopping = AtomicBoolean(false)
    private var libOk = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            else -> startTunnel(intent)
        }
        return START_STICKY
    }

    private fun startTunnel(intent: Intent?) {
        if (running) {
            emit("Туннель уже запущен")
            return
        }

        val host = intent?.getStringExtra(EXTRA_HOST)?.trim().orEmpty()
        val port = intent?.getIntExtra(EXTRA_PORT, 10808) ?: 10808
        val apps = intent?.getStringArrayListExtra(EXTRA_APPS)?.filter { it.isNotEmpty() } ?: emptyList()

        if (host.isEmpty()) {
            emit("Не указан адрес прокси — откройте HaswellProxy, вкладка «Общий прокси»")
            stopSelf()
            return
        }

        startForeground(NOTIFICATION_ID, buildNotification("Подключение к $host:$port…"))

        try {
            val builder = Builder()
                .setSession("HaswellProxy")
                .setMtu(1500)
                .addAddress("10.8.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")

            if (apps.isEmpty()) {
                // Весь трафик, кроме собственного — иначе наши же сокеты уйдут в туннель.
                builder.addDisallowedApplication(packageName)
            } else {
                for (pkg in apps) {
                    try {
                        builder.addAllowedApplication(pkg)
                    } catch (_: Exception) {
                        // приложение удалили — пропускаем
                    }
                }
                emit("Приложений в туннеле: ${apps.size}")
            }

            tun = builder.establish()
            if (tun == null) {
                emit("Не удалось поднять VPN — разрешение не выдано")
                stopSelf()
                return
            }

            libOk = NativeBridge.ensureLoaded()
            if (!libOk) {
                emit("Ошибка: не загрузилась библиотека туннеля (см. сборку APK)")
                stopTunnel()
                return
            }

            val config = buildConfig(host, port)
            val fd = tun!!.fd
            running = true

            worker = Thread {
                emit("Туннель включён: весь трафик → $host:$port")
                val rc = try {
                    NativeBridge.start(config.toByteArray(Charsets.UTF_8), fd)
                } catch (t: Throwable) {
                    emit("Туннель упал: ${t.message}")
                    -1
                }
                if (!stopping.get()) {
                    emit("Туннель остановлен (код $rc)")
                    running = false
                    stopTunnel()
                }
            }.also { it.start() }

        } catch (t: Throwable) {
            emit("Ошибка запуска: ${t.message}")
            stopTunnel()
        }
    }

    /** Конфиг hev-socks5-tunnel (YAML). */
    private fun buildConfig(host: String, port: Int): String = buildString {
        appendLine("tunnel:")
        appendLine("  mtu: 1500")
        appendLine("  ipv4: 10.8.0.2")
        appendLine("  icmp: 'off'")
        appendLine("socks5:")
        appendLine("  address: $host")
        appendLine("  port: $port")
        appendLine("  udp: 'udp'")
        appendLine("misc:")
        appendLine("  log-level: info")
        appendLine("  log-file: null")
    }

    private fun stopTunnel() {
        stopping.set(true)
        running = false
        try {
            if (libOk) NativeBridge.stop()
        } catch (_: Throwable) {
        }
        try {
            tun?.close()
        } catch (_: Throwable) {
        }
        tun = null
        worker = null
        stopForeground(true)
        stopSelf()
        emit("Прокси отключён")
    }

    override fun onRevoke() {
        emit("VPN отключён системой")
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Прокси HaswellProxy",
                NotificationManager.IMPORTANCE_LOW)
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
        val intent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("HaswellProxy")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentIntent(intent)
            .setOngoing(true)
            .build()
    }
}

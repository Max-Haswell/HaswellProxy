package ru.haswell.proxyclient

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Экран приложения: адрес общего прокси на компьютере, список приложений
 * и одна кнопка «Подключить».
 */
class MainActivity : Activity() {

    private lateinit var hostField: EditText
    private lateinit var portField: EditText
    private lateinit var statusView: TextView
    private lateinit var appsView: TextView
    private lateinit var connectButton: Button

    private val allowedApps = linkedSetOf<String>()

    private val vpnRequest = 1001

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        loadSettings()
        setContentView(buildUi())
        TunnelService.listener = { message -> runOnUiThread { log(message) } }
        refreshState()
    }

    override fun onDestroy() {
        TunnelService.listener = null
        super.onDestroy()
    }

    // ------------------------------------------------------------------ UI

    private fun buildUi(): ViewGroup {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0d1117"))
            setPadding(dp(18), dp(18), dp(18), dp(18))
        }

        root.addView(text("HaswellProxy", 24f, "#ffffff", bold = true))
        root.addView(text("Весь трафик телефона → прокси на компьютере → сервер Amnezia",
            13f, "#8b949e"))

        root.addView(text("Адрес компьютера в домашней сети", 13f, "#c9d1d9")
            .apply { setPadding(0, dp(20), 0, dp(6)) })
        hostField = EditText(this).apply {
            hint = "192.168.0.5"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6e7681"))
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine()
            setText(hostFieldValue)
        }
        root.addView(hostField)

        root.addView(text("Порт SOCKS5 (в HaswellProxy обычно 10808)", 13f, "#c9d1d9")
            .apply { setPadding(0, dp(14), 0, dp(6)) })
        portField = EditText(this).apply {
            hint = "10808"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6e7681"))
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine()
            setText(portFieldValue)
        }
        root.addView(portField)

        appsView = text("", 13f, "#8b949e").apply { setPadding(0, dp(14), 0, 0) }
        root.addView(appsView)

        val chooseApps = Button(this).apply {
            text = "Выбрать приложения"
            setOnClickListener { showAppPicker() }
        }
        root.addView(chooseApps)

        connectButton = Button(this).apply {
            text = "Подключить"
            setBackgroundColor(Color.parseColor("#7c6cf0"))
            setTextColor(Color.WHITE)
            setOnClickListener { toggle() }
        }
        root.addView(LinearLayout(this).apply {
            addView(connectButton, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            setPadding(0, dp(18), 0, 0)
        })

        statusView = text("Не подключено", 13f, "#8b949e").apply {
            setPadding(0, dp(18), 0, 0)
        }
        root.addView(statusView)

        root.addView(text(
            "Подсказка\n" +
            "1. На компьютере: HaswellProxy → «Общий прокси» → «Запустить общий прокси».\n" +
            "2. Телефон и компьютер — в одной Wi-Fi. Адрес компьютера виден в программе.\n" +
            "3. Вне дома: внешний IP и проброс портов 10808 на роутере.\n\n" +
            "Трафик идёт только через сервер Amnezia — прямого выхода нет.",
            12f, "#6e7681").apply { setPadding(0, dp(24), 0, 0) })

        return ScrollView(this).apply { addView(root) }
    }

    private fun text(value: String, size: Float, color: String, bold: Boolean = false): TextView =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(Color.parseColor(color))
            if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    // --------------------------------------------------------------- работа

    private fun toggle() {
        if (TunnelService.running) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            log("Отключаю…")
            return
        }
        saveSettings()
        val host = hostField.text.toString().trim()
        val port = portField.text.toString().trim().toIntOrNull() ?: 10808
        if (host.isEmpty()) {
            toast("Укажите адрес компьютера (он виден в HaswellProxy)")
            return
        }

        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            startActivityForResult(prepare, vpnRequest)
        } else {
            startTunnel(host, port)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnRequest) {
            if (resultCode == RESULT_OK) {
                val host = hostField.text.toString().trim()
                val port = portField.text.toString().trim().toIntOrNull() ?: 10808
                startTunnel(host, port)
            } else {
                toast("Без разрешения VPN трафик перехватить нельзя")
            }
        }
    }

    private fun startTunnel(host: String, port: Int) {
        val intent = Intent(this, TunnelService::class.java)
            .setAction(TunnelService.ACTION_START)
            .putExtra(TunnelService.EXTRA_HOST, host)
            .putExtra(TunnelService.EXTRA_PORT, port)
            .putStringArrayListExtra(TunnelService.EXTRA_APPS, ArrayList(allowedApps))

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        log("Запускаю туннель на $host:$port…")
    }

    private fun refreshState() {
        val running = TunnelService.running
        connectButton.text = if (running) "Отключить" else "Подключить"
        connectButton.setBackgroundColor(
            Color.parseColor(if (running) "#c4425a" else "#7c6cf0"))
        appsView.text = if (allowedApps.isEmpty()) {
            "Приложения: все (кроме этого)"
        } else {
            "Приложения: ${allowedApps.size} выбрано"
        }
        if (!running && statusView.text.isEmpty()) statusView.text = "Не подключено"
    }

    private fun log(message: String) {
        statusView.text = message
        refreshState()
    }

    // ------------------------------------------------------- выбор приложений

    private data class AppEntry(val pkg: String, val label: String, val system: Boolean)

    private fun showAppPicker() {
        val pm = packageManager
        val entries = ArrayList<AppEntry>()

        for (pkg in pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            if (pkg.packageName == packageName) continue
            val perms = pkg.requestedPermissions
            if (perms == null || !perms.contains(android.Manifest.permission.INTERNET)) continue
            val info = pkg.applicationInfo ?: continue
            val label = pm.getApplicationLabel(info).toString()
            val system = (info.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            entries.add(AppEntry(pkg.packageName, label, system))
        }

        entries.sortWith(Comparator<AppEntry> { a, b ->
            if (a.system != b.system) {
                if (a.system) 1 else -1
            } else {
                a.label.compareTo(b.label, ignoreCase = true)
            }
        })

        val labels = Array(entries.size) { entries[it].label }
        val checked = BooleanArray(entries.size) { allowedApps.contains(entries[it].pkg) }

        val dialog = AlertDialog.Builder(this)
            .setTitle("Через туннель пойдут")
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                val pkg = entries[which].pkg
                if (isChecked) allowedApps.add(pkg) else allowedApps.remove(pkg)
            }
            .setPositiveButton("Готово") { _, _ ->
                saveSettings()
                refreshState()
            }
            .setNeutralButton("Снять все") { _, _ ->
                allowedApps.clear()
                saveSettings()
                refreshState()
            }
            .create()

        // Список с галочками: делаем повыше, но не на весь экран
        dialog.setOnShowListener {
            val list = dialog.listView
            val lp = list.layoutParams
            if (lp != null) {
                lp.height = dp(420)
                list.layoutParams = lp
            }
        }
        dialog.show()
    }

    // ------------------------------------------------------------ настройки

    private fun loadSettings() {
        val prefs = getSharedPreferences("haswell", MODE_PRIVATE)
        hostFieldValue = prefs.getString("host", "") ?: ""
        portFieldValue = prefs.getString("port", "10808") ?: "10808"
        allowedApps.clear()
        allowedApps.addAll(prefs.getStringSet("apps", emptySet()) ?: emptySet())
    }

    private var hostFieldValue: String = ""
    private var portFieldValue: String = "10808"

    private fun saveSettings() {
        getSharedPreferences("haswell", MODE_PRIVATE).edit()
            .putString("host", hostField.text.toString().trim())
            .putString("port", portField.text.toString().trim())
            .putStringSet("apps", allowedApps)
            .apply()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }
}

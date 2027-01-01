package com.adthink.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import androidx.core.app.ServiceCompat
import com.adthink.engine.Engine
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * DNS-only VpnService. Only the local DNS address is routed into the TUN, so
 * other device traffic stays outside the VPN. The Go engine reads the DNS
 * queries from the TUN and answers them through AdGuard dnsproxy upstreams.
 *
 * The service setup follows Rethink DNS (which works on One UI 9 / Android 16):
 * a foreground service with type systemExempted (fallback connectedDevice),
 * startForeground called at once, establish() on the main thread, a configure
 * intent, and allowFamily for IPv4/IPv6 in DNS-only mode.
 */
class AdthinkVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.adthink.vpn.action.START"
        const val ACTION_STOP = "com.adthink.vpn.action.STOP"
        const val DNS_ADDR = "10.111.222.2"
        const val VPN_ADDR = "10.111.222.1"
        const val MTU = 1500
        private const val CHANNEL_ID = "adthink_status"
        private const val NOTIFICATION_ID = 1001
        private const val TAG = "AdthinkVPN"
        val running = MutableStateFlow(false)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var active = false
    @Volatile private var starting = false
    @Volatile private var wantStop = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (active || starting) return
        starting = true
        wantStop = false
        // Android 14+ and One UI require startForeground within 5 seconds,
        // with a service type that is declared in the manifest.
        promoteToForeground()

        Thread({
            Log.i(TAG, "Starting VPN service")
            val store = AppStore(this)
            // Push upstreams + rules before the tunnel starts (blocking is fine here).
            if (!EngineBridge.apply(store)) {
                Log.w(TAG, "Engine config has an error; starting tunnel anyway")
            }
            if (wantStop) {
                mainHandler.post { starting = false }
                return@Thread
            }
            // Rethink calls Builder.establish() on the main thread. Do the same.
            mainHandler.post { establishTunnel() }
        }, "adthink-vpn-start").start()
    }

    private fun promoteToForeground() {
        val notif = buildStartupNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val err1 = startForegroundWithType(ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED, notif)
            if (err1 != null) {
                Log.w(TAG, "systemExempted type failed ($err1); trying connectedDevice")
                val err2 = startForegroundWithType(ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE, notif)
                if (err2 != null) {
                    Log.e(TAG, "startForeground failed: $err1 / $err2")
                    failStart("Could not start the foreground service: $err2")
                }
            }
        } else {
            try {
                startForeground(NOTIFICATION_ID, notif)
            } catch (e: Exception) {
                Log.e(TAG, "startForeground failed", e)
                failStart("Could not start the foreground service: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    private fun startForegroundWithType(type: Int, notif: Notification): String? {
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notif, type)
            null
        } catch (e: Exception) {
            "${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun failStart(message: String) {
        EngineBridge.reportError(message)
        mainHandler.post {
            starting = false
            active = false
            running.value = false
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelf()
        }
    }

    private fun establishTunnel() {
        if (wantStop) {
            starting = false
            return
        }
        var establishError: String? = null
        val pfd: ParcelFileDescriptor? = try {
            val configureIntent = PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val builder = Builder()
                .setSession("Adthink")
                .setMtu(MTU)
                .addAddress(VPN_ADDR, 30)
                .addDnsServer(DNS_ADDR)
                .addRoute(DNS_ADDR, 32)
                .setConfigureIntent(configureIntent)
            // DNS-only VPN: IPv4 and IPv6 traffic that is not DNS bypasses the
            // tunnel (same as Rethink's DNS-only mode). Without this, IPv6 apps
            // can fail while the VPN is on.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                builder.allowFamily(OsConstants.AF_INET)
                builder.allowFamily(OsConstants.AF_INET6)
            }
            builder.establish()
        } catch (e: Exception) {
            establishError = e.message ?: e.javaClass.simpleName
            Log.e(TAG, "VPN establish() failed", e)
            null
        }
        if (pfd == null) {
            failStart(
                "Could not start the VPN tunnel: ${establishError ?: "establish() returned null"}. Check that another VPN or a device policy is not blocking Adthink."
            )
            return
        }
        if (wantStop) {
            runCatching { pfd.close() }
            starting = false
            return
        }
        Thread({
            val fd = pfd.detachFd()
            try {
                Engine.start(fd.toLong(), MTU.toLong(), DNS_ADDR)
                Log.i(TAG, "VPN tunnel is up")
                mainHandler.post {
                    starting = false
                    active = true
                    running.value = true
                    updateNotification()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Engine.start failed", e)
                runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                runCatching { Engine.stop() }
                failStart("Could not start the DNS engine: ${e.message ?: "unknown error"}")
            }
        }, "adthink-engine-start").start()
    }

    private fun stopVpn() {
        wantStop = true
        starting = false
        runCatching { Engine.stop() }
        active = false
        running.value = false
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun ensureChannel(nm: NotificationManager) {
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Adthink protection status", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        // A missing channel makes startForeground fail; create it synchronously.
        runCatching { ensureChannel(nm) }
        if (runCatching { nm.getNotificationChannel(CHANNEL_ID) }.getOrNull() == null) {
            runCatching { ensureChannel(nm) }
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, AdthinkVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Adthink")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_adthink)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_adthink, "Disconnect", stopIntent
                ).build()
            )
            .build()
    }

    private fun buildStartupNotification(): Notification = buildNotification("Starting DNS protection…")

    private fun updateNotification() {
        runCatching {
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIFICATION_ID, buildNotification("DNS filtering is active"))
        }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (active || starting) stopVpn()
        super.onDestroy()
    }
}

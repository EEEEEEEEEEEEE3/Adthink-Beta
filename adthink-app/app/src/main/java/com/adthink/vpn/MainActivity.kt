package com.adthink.vpn

import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.adthink.vpn.ui.AdthinkApp
import com.adthink.vpn.ui.AdthinkTheme

class MainActivity : ComponentActivity() {
    private companion object {
        const val TAG = "AdthinkVPN"
    }

    private val store by lazy { AppStore(applicationContext) }
    private val mainHandler = Handler(Looper.getMainLooper())
    private var consentInFlight = false

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        consentInFlight = false
        when (result.resultCode) {
            RESULT_OK -> {
                Log.i(TAG, "VPN consent granted")
                startVpnService()
            }
            RESULT_CANCELED -> {
                Log.w(TAG, "VPN consent cancelled")
                EngineBridge.reportError(
                    "VPN permission was not granted. Tap Connect and choose OK in the connection request."
                )
            }
            else -> {
                Log.w(TAG, "VPN consent failed (result=${result.resultCode})")
                EngineBridge.reportError("Android could not prepare the VPN. Check that another VPN or Always-on VPN is not blocking Adthink.")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AdthinkTheme {
                AdthinkApp(
                    store = store,
                    onConnect = { connect() },
                    onDisconnect = { disconnect() },
                )
            }
        }
    }

    private fun connect() {
        if (consentInFlight) return
        // Ask for VPN permission first. Asking for the notification permission
        // first and opening the VPN consent from its callback can drop the VPN
        // dialog on some Samsung builds.
        mainHandler.post { proceedConnect() }
    }

    private fun proceedConnect() {
        val consent = try {
            VpnService.prepare(this)
        } catch (e: IllegalStateException) {
            // Lockdown mode: another VPN is always-on and blocks connections without VPN.
            Log.e(TAG, "VPN is in lockdown mode", e)
            EngineBridge.reportError("Another VPN is set as Always-on VPN with 'Block connections without VPN'. Turn that off in Android VPN settings, then try again.")
            return
        } catch (e: SecurityException) {
            Log.e(TAG, "VpnService.prepare was rejected", e)
            EngineBridge.reportError("Android rejected the VPN request: ${e.message ?: "SecurityException"}")
            return
        } catch (e: NullPointerException) {
            // Seen on some OEM builds when system-wide VPN mode is unavailable.
            Log.e(TAG, "VpnService.prepare failed with NullPointerException", e)
            EngineBridge.reportError("This device does not support system-wide VPN mode.")
            return
        } catch (e: Exception) {
            Log.e(TAG, "VpnService.prepare failed", e)
            EngineBridge.reportError("Could not request VPN permission: ${e.message ?: e.javaClass.simpleName}")
            return
        }
        if (consent != null) {
            // Same flow as Rethink: explain first, then open the system VPN
            // request from the dialog button (a fresh tap from the user).
            showConsentInfoDialog(consent)
        } else {
            Log.i(TAG, "VPN already allowed; starting service")
            startVpnService()
        }
    }

    private fun showConsentInfoDialog(consent: Intent) {
        try {
            AlertDialog.Builder(this)
                .setTitle("VPN connection request")
                .setMessage("Android will ask you to allow Adthink to set up a VPN connection. Adthink uses it only for DNS filtering. Tap Continue, then tap OK on the Android dialog.")
                .setCancelable(true)
                .setPositiveButton("Continue") { _, _ -> launchConsent(consent) }
                .setNegativeButton("Cancel", null)
                .show()
        } catch (e: Exception) {
            Log.e(TAG, "Could not show the VPN info dialog", e)
            launchConsent(consent)
        }
    }

    private fun launchConsent(consent: Intent) {
        if (consentInFlight) return
        try {
            consentInFlight = true
            Log.i(TAG, "Showing VPN consent dialog")
            vpnConsent.launch(consent)
        } catch (e: ActivityNotFoundException) {
            consentInFlight = false
            Log.e(TAG, "No VPN consent dialog activity", e)
            EngineBridge.reportError("This device has no VPN consent dialog. Check that another VPN, Always-on VPN, or a device policy does not block it.")
        } catch (e: Exception) {
            consentInFlight = false
            Log.e(TAG, "Could not show VPN consent dialog", e)
            EngineBridge.reportError("This device did not open the VPN consent dialog: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun startVpnService() {
        // Rethink starts the VPN service with startForegroundService; the
        // service calls startForeground at once. The service applies stored
        // upstreams and rules on its worker thread.
        val intent = Intent(this, AdthinkVpnService::class.java).setAction(AdthinkVpnService.ACTION_START)
        try {
            ContextCompat.startForegroundService(this, intent)
        } catch (e: Exception) {
            Log.e(TAG, "startForegroundService failed", e)
            EngineBridge.reportError("Could not start the VPN service: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun disconnect() {
        val intent = Intent(this, AdthinkVpnService::class.java).setAction(AdthinkVpnService.ACTION_STOP)
        try {
            startService(intent)
        } catch (e: Exception) {
            Log.e(TAG, "stopService failed", e)
            EngineBridge.reportError("Could not stop the VPN service: ${e.message ?: e.javaClass.simpleName}")
        }
    }
}

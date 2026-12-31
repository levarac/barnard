// Use of this source code is governed by a BSD-style license.

package org.levarac.barnard

import android.Manifest
import android.app.Activity
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.Settings
import android.util.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry
import org.levarac.barnard.BarnardCrypto.toHex
import org.levarac.barnard.BuildConfig
import java.util.UUID

private const val TAG = "BarnardBLE"

internal fun isRuntimePermissionRequestBlocked(
    sdkInt: Int,
    hasPermission: Boolean,
    wasRequestedBefore: Boolean,
    shouldShowRequestPermissionRationale: Boolean
): Boolean {
    if (sdkInt < 23 || hasPermission) return false
    if (!wasRequestedBefore) return false
    return !shouldShowRequestPermissionRationale
}

/**
 * Barnard v2 BLE controller.
 *
 * GATT service (fixed UUID):
 * - B002 RPID (Read, 17 bytes)
 * - B003 displayId (Read, 4 bytes when joined to an event) — SHA256(TEK)[0:4]
 * - B004 EventCodeHash (Read, 0 or 8 bytes)
 *
 * TEK is never transmitted over BLE in v2.
 */
internal class BarnardController(
    private val appContext: Context,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler, PluginRegistry.RequestPermissionsResultListener {
    private companion object {
        const val permissionRequestCode = 0xB4D
        const val permissionRequestedKeyPrefix = "permission_requested:"
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    private val methods = MethodChannel(messenger, "barnard/methods")
    private val events = EventChannel(messenger, "barnard/events")
    private val debugEvents = EventChannel(messenger, "barnard/debugEvents")

    private var eventSink: EventChannel.EventSink? = null
    private var debugEventSink: EventChannel.EventSink? = null
    private var activity: Activity? = null
    private var pendingPermissionResult: MethodChannel.Result? = null

    // MARK: - UUIDs

    private val serviceUuid: UUID = UUID.fromString("0000B001-0000-1000-8000-00805F9B34FB")
    private val rpidCharUuid: UUID = UUID.fromString("0000B002-0000-1000-8000-00805F9B34FB")
    private val displayIdCharUuid: UUID = UUID.fromString("0000B003-0000-1000-8000-00805F9B34FB")
    private val eventCodeHashCharUuid: UUID = UUID.fromString("0000B004-0000-1000-8000-00805F9B34FB")

    // MARK: - Bluetooth

    private val bluetoothManager: BluetoothManager? =
        appContext.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager?.adapter

    private val serviceRegistration = BarnardV2Policy.ServiceRegistration<BluetoothGattServer>()

    // MARK: - State

    @Volatile private var isScanning: Boolean = false
    @Volatile private var isAdvertising: Boolean = false
    private var allowDuplicates: Boolean = true
    @Volatile private var formatVersion: Int = 1
    private var debugOriginalName: String? = null
    private val unavailableRssi: Int = 127
    private var eninMode: BarnardCrypto.EninMode = BarnardCrypto.EninMode.FIXED_LENGTH
    private var eninSeconds: Long = 300L
    private var beaconChain: BarnardCrypto.BeaconChainConfig = BarnardCrypto.BeaconChainConfig()

    // MARK: - Event Mode

    @Volatile private var eventCode: String? = null
    @Volatile
    private var currentTek: ByteArray = ByteArray(16)

    private data class CachedReporterPayload(
        val enin: UInt,
        val tekHash: Int,
        val payload: ByteArray,
    )

    private var cachedReporterPayload: CachedReporterPayload? = null

    // MARK: - Discovery State

    private val discoveredRssi: MutableMap<String, Int> = mutableMapOf()
    private val discoveredAt: MutableMap<String, Long> = mutableMapOf()
    private val lastDiscoveryNameById: MutableMap<String, String> = mutableMapOf()

    private fun isDebugBuild(): Boolean {
        return BuildConfig.BUILD_TYPE != "release"
    }

    // MARK: - Connection Queue

    private val connectQueue: ArrayDeque<BluetoothDevice> = ArrayDeque()
    private val lastConnectAttemptAtMs: MutableMap<String, Long> = mutableMapOf()
    private val resolutionBackoffUntilMs: MutableMap<String, Long> = mutableMapOf()
    private val boundaryRetryOverrides = mutableSetOf<String>()
    private val usedBoundaryRetryOverrides = mutableSetOf<String>()
    private var retryToken = Any()
    private val pendingBoundaryRetryDevices: MutableMap<String, BluetoothDevice> = mutableMapOf()
    private val boundaryRetryBudget = BarnardV2Policy.BoundaryRetryBudget()
    @Volatile private var activeGatt: BluetoothGatt? = null
    private class PendingConnection(val device: BluetoothDevice)
    private var pendingConnect: PendingConnection? = null

    private val maxConnectQueue: Int = 20
    private val cooldownPerPeerMs: Long = 10_000
    private val resolutionFailureBackoffMs: Long = 30_000
    private val resolutionRejectedBackoffMs: Long = 5 * 60_000

    // `connectGatt` has no built-in deadline; a hung connection to a peer
    // whose BLE MAC has since rotated pins `activeGatt` forever, starving
    // every subsequently-discovered peripheral as "scan only, awaiting
    // GATT". Arm a manual watchdog that closes the GATT and releases the
    // pin if the current service exceeds its deadline.
    private val connectTimeoutMs: Long = 8_000
    private var connectWatchdog: Runnable? = null

    // MARK: - Central GATT State (v2)

    private data class GattReadValues(
        var services: List<BluetoothGattService> = emptyList(),
        val serviceIndex: Int = 0,
        var resolved: Boolean = false,
        var eventCodeHash: ByteArray? = null,
        var rpid: ByteArray? = null,
        var rpidReadStartedAtMs: Long? = null,
        var rpidReadCompletedAtMs: Long? = null,
        var waitingForDisplayId: Boolean = false,
        var detectedDisplayId: ByteArray? = null
    )

    private val peripheralReadValues: MutableMap<String, GattReadValues> = mutableMapOf()

    // MARK: - Known Peers (for high-rate RSSI updates)

    private data class KnownPeer(
        val rpid: ByteArray,
        val enin: Long,
        val detectedDisplayId: String?,
        val debugLocalName: String?
    )

    private val knownPeers: MutableMap<String, KnownPeer> = mutableMapOf()

    // MARK: - Storage

    private val prefs: SharedPreferences =
        appContext.getSharedPreferences("barnard", Context.MODE_PRIVATE)

    init {
        methods.setMethodCallHandler(this)

        events.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, sink: EventChannel.EventSink) {
                eventSink = sink
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })

        debugEvents.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, sink: EventChannel.EventSink) {
                debugEventSink = sink
            }

            override fun onCancel(arguments: Any?) {
                debugEventSink = null
            }
        })

        initializeTek()
    }

    private fun initializeTek() {
        eventCode = prefs.getString("eventCode", null)

        val deviceSecret = getOrCreateDeviceSecret()
        currentTek = if (eventCode != null) {
            BarnardCrypto.deriveTekForEvent(deviceSecret, eventCode!!)
        } else {
            BarnardCrypto.deriveTekForAnonymous(deviceSecret)
        }
    }

    fun setActivity(activity: Activity?) {
        this.activity = activity
    }

    fun dispose() {
        methods.setMethodCallHandler(null)
        stopScan()
        stopAdvertise()
        pendingPermissionResult?.error("E_DISPOSED", "BarnardController disposed before permission result", null)
        pendingPermissionResult = null
        activity = null
        eventSink = null
        debugEventSink = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getCapabilities" -> result.success(
                mapOf(
                    "supportedTransports" to listOf("ble"),
                    "supportsConnectionlessRpid" to false,
                    "supportsGattFallback" to true,
                    "supportsBackground" to false,
                    "supportsHighRateRssi" to false,
                    "eninMode" to eninModeName(),
                    "eninSeconds" to eninSeconds,
                    "beaconChain" to beaconChainMap(),
                )
            )

            "getState" -> result.success(
                mapOf(
                    "isScanning" to isScanning,
                    "isAdvertising" to isAdvertising,
                    "eventCode" to eventCode,
                    "eninMode" to eninModeName(),
                    "eninSeconds" to eninSeconds,
                    "beaconChain" to beaconChainMap(),
                )
            )

            "configure" -> {
                val args = call.arguments as? Map<*, *> ?: emptyMap<Any, Any>()
                configure(args)
                result.success(null)
            }

            "getCurrentEventCode" -> result.success(eventCode)

            "getMyDisplayId" -> result.success(BarnardCrypto.displayIdString(currentTek))

            "getCurrentRpi" -> {
                val rpik = BarnardCrypto.deriveRpik(currentTek)
                val rpi = BarnardCrypto.generateRpi(rpik, currentEnin())
                result.success(rpi.toHex())
            }

            "getCurrentEnin" -> result.success(currentEnin().toLong())

            "exportCurrentTek" -> {
                // Explicit privacy egress. SDK never transmits TEK over BLE.
                //
                // Deprecated (barnard#63): exposing the raw TEK lets anyone
                // derive every RPID and the displayId for it. Use
                // BarnardIdentityController's "proveRpidOwnership" instead.
                // Kept (not removed) for backward compatibility.
                result.success(currentTek.toHex())
            }

            "getPermissionStatus" -> result.success(getPermissionStatus())

            "requestPermissions" -> requestPermissions(result)

            "openAppSettings" -> {
                openAppSettings()
                result.success(null)
            }

            "startScan" -> {
                val args = call.arguments as? Map<*, *> ?: emptyMap<Any, Any>()
                allowDuplicates = args["allowDuplicates"] as? Boolean ?: true
                startScan()
                result.success(null)
            }

            "stopScan" -> {
                stopScan()
                result.success(null)
            }

            "startAdvertise" -> {
                val args = call.arguments as? Map<*, *> ?: emptyMap<Any, Any>()
                formatVersion = acceptFormatVersion(args["formatVersion"])
                startAdvertise()
                result.success(null)
            }

            "stopAdvertise" -> {
                stopAdvertise()
                result.success(null)
            }

            "startAuto" -> {
                val args = call.arguments as? Map<*, *> ?: emptyMap<Any, Any>()
                val scan = args["scan"] as? Map<*, *>
                val adv = args["advertise"] as? Map<*, *>
                allowDuplicates = scan?.get("allowDuplicates") as? Boolean ?: true
                formatVersion = acceptFormatVersion(adv?.get("formatVersion"))

                val wasScanning = isScanning
                val wasAdvertising = isAdvertising
                startScan()
                startAdvertise()
                result.success(
                    mapOf(
                        "scanningStarted" to (!wasScanning && isScanning),
                        "advertisingStarted" to (!wasAdvertising && isAdvertising),
                        "issues" to emptyList<Any>(),
                    )
                )
            }

            "stopAuto" -> {
                stopScan()
                stopAdvertise()
                result.success(null)
            }

            "dispose" -> {
                dispose()
                result.success(null)
            }

            "joinEvent" -> {
                val args = call.arguments as? Map<*, *>
                val code = args?.get("eventCode") as? String
                if (code == null) {
                    result.error("INVALID_ARGUMENT", "eventCode required", null)
                    return
                }
                joinEvent(code)
                result.success(null)
            }

            "leaveEvent" -> {
                leaveEvent()
                result.success(null)
            }

            else -> result.notImplemented()
        }
    }

    // MARK: - Event Mode Control

    private fun joinEvent(code: String) {
        resetPeerDiscoveryState("join_event")
        val deviceSecret = getOrCreateDeviceSecret()
        val nextTek = BarnardCrypto.deriveTekForEvent(deviceSecret, code)
        synchronized(this) {
            eventCode = code
            cachedReporterPayload = null
            currentTek = nextTek
            rebuildGattServerIfNeeded()
            prefs.edit().putString("eventCode", code).apply()
        }

        emitState("join_event")
        emitDebug("info", "join_event", mapOf(
            "eventCode" to code,
            "myDisplayId" to BarnardCrypto.displayIdString(currentTek)
        ))
    }

    private fun leaveEvent() {
        resetPeerDiscoveryState("leave_event")
        val deviceSecret = getOrCreateDeviceSecret()
        val nextTek = BarnardCrypto.deriveTekForAnonymous(deviceSecret)
        synchronized(this) {
            eventCode = null
            cachedReporterPayload = null
            currentTek = nextTek
            rebuildGattServerIfNeeded()
            prefs.edit().remove("eventCode").apply()
        }

        emitState("leave_event")
        emitDebug("info", "leave_event", null)
    }

    private val isEventMode: Boolean
        get() = eventCode != null

    private fun configure(args: Map<*, *>) {
        val mode = when (args["eninMode"] as? String) {
            "beaconSlot" -> BarnardCrypto.EninMode.BEACON_SLOT
            else -> BarnardCrypto.EninMode.FIXED_LENGTH
        }
        val seconds = ((args["eninSeconds"] as? Number)?.toLong() ?: 300L).coerceIn(12L, 3600L)
        val chain = args["beaconChain"] as? Map<*, *>
        val config = BarnardCrypto.BeaconChainConfig(
            chainId = chain?.get("chainId") as? String ?: "mainnet",
            genesisUnixSeconds = (chain?.get("genesisUnixSeconds") as? Number)?.toLong() ?: 1606824023L,
            slotSeconds = (chain?.get("slotSeconds") as? Number)?.toLong() ?: 12L,
        )

        synchronized(gattCallback) {
            if (eninMode != mode || eninSeconds != seconds || beaconChain != config) {
                resetPeerDiscoveryState("configure")
                synchronized(this) {
                    eninMode = mode
                    eninSeconds = seconds
                    beaconChain = config
                }
            }
            (args["eventCode"] as? String)?.let { code ->
                if (code.isNotEmpty() && code != eventCode) joinEvent(code)
            }
            knownPeers.clear()
        }
        emitDebug("info", "configure", mapOf(
            "eninMode" to eninModeName(),
            "eninSeconds" to eninSeconds,
            "beaconChain" to beaconChainMap(),
        ))
    }

    private fun currentEnin(timestampMs: Long = System.currentTimeMillis()): UInt {
        return BarnardCrypto.calculateEnin(
            timestampMs = timestampMs,
            mode = eninMode,
            eninSeconds = eninSeconds,
            beaconChain = beaconChain,
        )
    }

    private fun eninModeName(): String {
        return when (eninMode) {
            BarnardCrypto.EninMode.BEACON_SLOT -> "beaconSlot"
            BarnardCrypto.EninMode.FIXED_LENGTH -> "fixedLength"
        }
    }

    private fun beaconChainMap(): Map<String, Any> = mapOf(
        "chainId" to beaconChain.chainId,
        "genesisUnixSeconds" to beaconChain.effectiveGenesisUnixSeconds,
        "slotSeconds" to beaconChain.effectiveSlotSeconds,
    )

    private fun getEventCodeHash(): ByteArray {
        val code = eventCode ?: return ByteArray(0)
        return BarnardCrypto.computeEventCodeHash(code)
    }

    private fun eventCodeHashMatches(peerHash: ByteArray): Boolean {
        return peerHash.contentEquals(getEventCodeHash())
    }

    // MARK: - DeviceSecret Management

    private fun getOrCreateDeviceSecret(): ByteArray =
        BarnardDeviceSecretStorage.getOrCreate(prefs)

    // MARK: - Scan Control

    private fun startScan() {
        val a = adapter ?: run {
            emitConstraint("bluetooth_unavailable", "BluetoothAdapter is null")
            return
        }
        if (!a.isEnabled) {
            emitConstraint("bluetooth_off", "Bluetooth is disabled")
            return
        }
        if (!hasScanPermission()) {
            emitConstraint("permission_denied", "Missing ${requiredScanPermission()} permission", requiredAction = "grant_permission")
            return
        }
        val s = adapter?.bluetoothLeScanner ?: run {
            emitError("scan_failed", "BluetoothLeScanner is null", recoverable = true)
            return
        }
        val cb = createScanCallback()
        val previous = synchronized(gattCallback) {
            if (isScanning) return
            isScanning = true
            scanCallback.also { scanCallback = cb }
        }

        previous?.let { old ->
            try {
                s.stopScan(old)
            } catch (e: Exception) {
                Log.w(TAG, "stopScan before start failed: ${e.message}")
            }
        }

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setReportDelay(0)
            .build()

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(serviceUuid))
            .build()

        Log.i(TAG, "Starting BLE scan with scanner: $s, callback: $cb, filter: $serviceUuid")
        try {
            s.startScan(listOf(filter), settings, cb)
        } catch (e: Exception) {
            synchronized(gattCallback) {
                if (scanCallback === cb) isScanning = false
            }
            throw e
        }
        if (synchronized(gattCallback) { scanCallback !== cb || !isScanning }) {
            s.stopScan(cb)
            return
        }

        s.flushPendingScanResults(cb)
        Log.i(TAG, "BLE scan started (LOW_LATENCY, service UUID filter)")
        emitState("scan_start")
        emitDebug("info", "scan_start", mapOf("allowDuplicates" to allowDuplicates))
    }

    private fun stopScan() {
        val cb = synchronized(gattCallback) {
            if (!isScanning) return
            isScanning = false
            val previous = scanCallback
            scanCallback = null
            resetPeerDiscoveryState("scan_stop")
            previous
        }
        if (cb != null && hasScanPermission()) {
            adapter?.bluetoothLeScanner?.stopScan(cb)
        }

        emitState("scan_stop")
        emitDebug("info", "scan_stop", null)
    }

    private fun resetPeerDiscoveryState(reason: String): Unit = synchronized(gattCallback) {
        cancelConnectWatchdog()
        mainHandler.removeCallbacksAndMessages(retryToken)
        retryToken = Any()
        connectQueue.clear()
        pendingConnect = null
        activeGatt?.close()
        activeGatt = null

        discoveredRssi.clear()
        discoveredAt.clear()
        lastDiscoveryNameById.clear()
        lastConnectAttemptAtMs.clear()
        resolutionBackoffUntilMs.clear()
        boundaryRetryOverrides.clear()
        usedBoundaryRetryOverrides.clear()
        pendingBoundaryRetryDevices.clear()
        boundaryRetryBudget.clearAll()
        peripheralReadValues.clear()
        knownPeers.clear()

        emitDebug("info", "peer_cache_reset", mapOf("reason" to reason))
    }

    // MARK: - Advertise Control

    private fun startAdvertise() {
        val a = adapter ?: run {
            emitConstraint("bluetooth_unavailable", "BluetoothAdapter is null")
            return
        }
        if (!a.isEnabled) {
            emitConstraint("bluetooth_off", "Bluetooth is disabled")
            return
        }
        if (!hasAdvertisePermission()) {
            emitConstraint("permission_denied", "Missing BLUETOOTH_ADVERTISE permission", requiredAction = "grant_permission")
            return
        }
        if (!a.isMultipleAdvertisementSupported) {
            emitConstraint("advertise_unsupported", "Multiple advertisement not supported")
            return
        }
        if (!hasConnectPermission()) {
            emitConstraint(
                "permission_denied",
                "Missing BLUETOOTH_CONNECT permission",
                requiredAction = "grant_permission"
            )
            return
        }
        val adv = a.bluetoothLeAdvertiser ?: run {
            emitError("advertise_failed", "BluetoothLeAdvertiser is null", recoverable = true)
            return
        }
        if (isAdvertising && serviceRegistration.hasServer()) return

        val localName = if (isDebugBuild()) {
            val deviceSecret = getOrCreateDeviceSecret()
            val tail = if (deviceSecret.size >= 2) {
                deviceSecret.copyOfRange(deviceSecret.size - 2, deviceSecret.size)
            } else {
                deviceSecret
            }
            val suffix = tail.joinToString("") { "%02x".format(it) }.uppercase()
            val debugName = "BND-" + if (suffix.isEmpty()) "DEAD" else suffix
            debugName
        } else {
            "BNRD"
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(serviceUuid))
            .setIncludeDeviceName(isDebugBuild())
            .build()
        val cb = synchronized(this) {
            // Event switches and stop must see the server and its Advertise owner together.
            if (!ensureGattServer()) return
            if (isAdvertising) return
            if (isDebugBuild()) {
                if (debugOriginalName == null && !a.name.isNullOrEmpty()) debugOriginalName = a.name
                if (a.name != localName) a.name = localName
            }
            isAdvertising = true
            createAdvertiseCallback().also { advertiseCallback = it }
        }
        try {
            adv.startAdvertising(settings, data, cb)
        } catch (e: Exception) {
            clearAdvertiseState(cb)
            throw e
        }
        if (synchronized(this) { advertiseCallback !== cb || !isAdvertising }) {
            adv.stopAdvertising(cb)
            return
        }
        emitState("advertise_start")
        emitDebug(
            "info",
            "advertise_start",
            mapOf(
                "formatVersion" to formatVersion,
                "serviceUuid" to serviceUuid.toString(),
                "localName" to localName,
            )
        )
    }

    private fun stopAdvertise() {
        val cb = synchronized(this) {
            if (!isAdvertising) return
            advertiseCallback
        }
        if (hasAdvertisePermission()) {
            adapter?.bluetoothLeAdvertiser?.stopAdvertising(cb)
        }
        if (!clearAdvertiseState(cb)) return
        emitState("advertise_stop")
        emitDebug("info", "advertise_stop", null)
    }

    private fun clearAdvertiseState(cb: AdvertiseCallback, errorCode: Int? = null): Boolean {
        val server = synchronized(this) {
            if (advertiseCallback !== cb || !isAdvertising) return false
            if (errorCode != null) emitError("advertise_failed", "errorCode=$errorCode", recoverable = true)
            if (BuildConfig.DEBUG) {
                val original = debugOriginalName
                if (original != null && adapter?.name != original) {
                    adapter?.name = original
                }
                debugOriginalName = null
            }
            isAdvertising = false
            serviceRegistration.clear()
        }
        server?.close()
        if (errorCode != null) emitState("advertise_failed")
        return true
    }

    // MARK: - GATT Server (v2)

    @SuppressLint("MissingPermission")
    private fun ensureGattServer(): Boolean =
        serviceRegistration.hasServer() || buildAndAddGattServer()

    @SuppressLint("MissingPermission")
    private fun rebuildGattServerIfNeeded() {
        val previous = serviceRegistration.clear()
        if (!hasConnectPermission()) return
        previous?.close()
        if (isAdvertising) {
            buildAndAddGattServer()
        }
    }

    @SuppressLint("MissingPermission")
    @Synchronized
    private fun buildAndAddGattServer(): Boolean {
        if (!hasConnectPermission()) {
            emitConstraint("permission_denied", "Missing BLUETOOTH_CONNECT permission", requiredAction = "grant_permission")
            return false
        }
        val callback = GattServerCallback()
        val server = bluetoothManager?.openGattServer(appContext, callback) ?: run {
            emitError("gatt_service_add_failed", "openGattServer failed", recoverable = true)
            return false
        }
        callback.server = server

        val service = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)

        // B002 RPID (Read only)
        val rpidCh = BluetoothGattCharacteristic(
            rpidCharUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        service.addCharacteristic(rpidCh)

        // B003 displayId (Read only) — v2: was TEK (r/w), now event-scoped SHA256(TEK)[0:4]
        val displayIdCh = BluetoothGattCharacteristic(
            displayIdCharUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        service.addCharacteristic(displayIdCh)

        // B004 EventCodeHash (Read only)
        val eventCodeHashCh = BluetoothGattCharacteristic(
            eventCodeHashCharUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        service.addCharacteristic(eventCodeHashCh)

        if (!serviceRegistration.start(server) { server.addService(service) }) {
            server.close()
            emitError("gatt_service_add_failed", "addService failed", recoverable = true)
            return false
        }
        return true
    }

    // MARK: - RPID Payload Generation

    /**
     * Build the 17-byte RPID wire form at [nowMs], atomically deriving ENIN
     * and RPI from the same timestamp.
     */
    @Synchronized
    private fun computePayload(nowMs: Long): ByteArray = reporterSnapshot(nowMs).payload

    @Synchronized
    private fun reporterSnapshot(nowMs: Long): CachedReporterPayload {
        val enin = currentEnin(nowMs)
        val tek = currentTek
        val tekHash = tek.contentHashCode()
        val cached = cachedReporterPayload
        if (cached != null && cached.enin == enin && cached.tekHash == tekHash) {
            return cached
        }

        val rpik = BarnardCrypto.deriveRpik(tek)
        val rpi = BarnardCrypto.generateRpi(rpik, enin)

        val payload = ByteArray(17)
        payload[0] = (formatVersion and 0xFF).toByte()
        System.arraycopy(rpi, 0, payload, 1, 16)
        return CachedReporterPayload(enin, tekHash, payload).also { cachedReporterPayload = it }
    }

    // MARK: - Event Emission

    private fun emitState(reasonCode: String?) {
        val payload = mapOf(
            "type" to "state",
            "timestamp" to BarnardIso8601.now(),
            "state" to mapOf(
                "isScanning" to isScanning,
                "isAdvertising" to isAdvertising,
                "eventCode" to eventCode,
                "eninMode" to eninModeName(),
                "eninSeconds" to eninSeconds,
                "beaconChain" to beaconChainMap(),
            ),
            "reasonCode" to reasonCode,
        )
        mainHandler.post { eventSink?.success(payload) }
    }

    private fun emitConstraint(code: String, message: String?, requiredAction: String? = null) {
        val payload = mapOf(
            "type" to "constraint",
            "timestamp" to BarnardIso8601.now(),
            "code" to code,
            "message" to message,
            "requiredAction" to requiredAction,
        )
        mainHandler.post { eventSink?.success(payload) }
    }

    private fun emitError(code: String, message: String, recoverable: Boolean? = null) {
        val payload = mapOf(
            "type" to "error",
            "timestamp" to BarnardIso8601.now(),
            "code" to code,
            "message" to message,
            "recoverable" to recoverable,
        )
        mainHandler.post { eventSink?.success(payload) }
    }

    /**
     * Emit v2 detection event. Byte-valued fields are lowercase hex.
     */
    private fun emitDetection(
        timestampMs: Long,
        rssi: Int,
        payloadBytes: ByteArray,
        detectedDisplayIdHex: String?,
        debugLocalName: String? = null
    ) {
        val version = payloadBytes[0].toInt() and 0xFF

        // Atomic reporter snapshot at the observation timestamp.
        val reporter = reporterSnapshot(timestampMs)
        val enin = reporter.enin.toLong()

        val payload = mutableMapOf<String, Any?>(
            "type" to "detection",
            "timestamp" to BarnardIso8601.fromMs(timestampMs),
            "transport" to "ble",
            "formatVersion" to version,
            "rpid" to payloadBytes.toHex(),
            "reporterRpid" to reporter.payload.toHex(),
            "detectedDisplayId" to detectedDisplayIdHex,
            "enin" to enin,
            "rssi" to rssi,
            "rssiSummary" to null,
            "payloadRaw" to payloadBytes.toHex(),
        )

        if (isDebugBuild() && debugLocalName != null) {
            payload["debugLocalName"] = debugLocalName
        }

        mainHandler.post { eventSink?.success(payload) }
    }

    private fun emitRssiUpdate(address: String, rssi: Int, timestampMs: Long) {
        if (!isUsableRssi(rssi)) return
        val peer = knownPeers[address] ?: return

        // Atomic reporter snapshot (same contract as DetectionEvent).
        val reporter = reporterSnapshot(timestampMs)
        val enin = reporter.enin.toLong()

        val payload = mutableMapOf<String, Any?>(
            "type" to "rssi_update",
            "timestamp" to BarnardIso8601.fromMs(timestampMs),
            "rpid" to peer.rpid.toHex(),
            "reporterRpid" to reporter.payload.toHex(),
            "enin" to enin,
            "rssi" to rssi,
        )

        if (peer.detectedDisplayId != null) {
            payload["detectedDisplayId"] = peer.detectedDisplayId
        }
        if (isDebugBuild() && peer.debugLocalName != null) {
            payload["debugLocalName"] = peer.debugLocalName
        }

        mainHandler.post { eventSink?.success(payload) }
    }

    private fun isUsableRssi(rssi: Int): Boolean {
        return rssi != unavailableRssi
    }

    private fun emitDebug(level: String, name: String, data: Map<String, Any?>?) {
        val payload = mapOf(
            "type" to "debug",
            "timestamp" to BarnardIso8601.now(),
            "level" to level,
            "name" to name,
            "data" to data,
        )
        mainHandler.post { debugEventSink?.success(payload) }
    }

    /**
     * Accept a caller-provided formatVersion. v2 only ships format 1, so
     * clamp to 1 and emit a debug warning otherwise. Advertising format 2+
     * would make the device silently undiscoverable to all v2 peers.
     */
    private fun acceptFormatVersion(raw: Any?): Int {
        val v = raw as? Int ?: return 1
        if (v == 1) return 1
        emitDebug("warn", "format_version_clamped", mapOf("requested" to v, "applied" to 1))
        return 1
    }

    // MARK: - Permissions

    fun getPermissionStatus(): Map<String, Any> {
        val required = requiredRuntimePermissions()
        val missing = required.filter { !hasPermission(it) }
        val blocked = missing.filter { isPermissionRequestBlocked(it) }
        val requestable = missing.filterNot { blocked.contains(it) }
        val permissions = required.associateWith { permission ->
            if (hasPermission(permission)) "granted" else "denied"
        }
        // BLE capability requires both runtime permission AND hardware support.
        // Android Emulator and BLE-less devices report permission grants but
        // cannot actually scan or advertise — host apps would otherwise enable
        // BLE-only UI based on permission state alone. See issue #57.
        val hasBleHardware = appContext.packageManager
            .hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        val a = adapter
        val hasAdvertiseHardware = hasBleHardware &&
            a != null &&
            a.bluetoothLeAdvertiser != null &&
            a.isMultipleAdvertisementSupported
        return mapOf(
            "platform" to "android",
            "permissions" to permissions,
            "requiredPermissions" to required,
            "missingPermissions" to missing,
            "requestablePermissions" to requestable,
            "blockedPermissions" to blocked,
            "canScan" to (hasScanPermission() && hasBleHardware),
            "canAdvertise" to (
                hasAdvertisePermission() && hasConnectPermission() && hasAdvertiseHardware
            ),
        )
    }

    private fun requestPermissions(result: MethodChannel.Result) {
        val missing = requiredRuntimePermissions().filter { !hasPermission(it) }
        if (missing.isEmpty()) {
            val status = getPermissionStatus()
            val pending = pendingPermissionResult
            pendingPermissionResult = null
            pending?.success(status)
            result.success(status)
            return
        }
        val requestable = missing.filterNot { isPermissionRequestBlocked(it) }
        if (requestable.isEmpty()) {
            result.success(getPermissionStatus())
            return
        }

        val currentActivity = activity
        if (currentActivity == null) {
            result.error(
                "E_NO_ACTIVITY",
                "requestPermissions requires an attached Activity",
                getPermissionStatus()
            )
            return
        }

        if (pendingPermissionResult != null) {
            result.error(
                "E_PERMISSION_REQUEST_IN_PROGRESS",
                "A Barnard permission request is already in progress",
                getPermissionStatus()
            )
            return
        }

        pendingPermissionResult = result
        try {
            currentActivity.requestPermissions(requestable.toTypedArray(), permissionRequestCode)
        } catch (e: Exception) {
            pendingPermissionResult = null
            result.error("E_REQUEST_PERMISSIONS", e.message, null)
            return
        }
        markPermissionsRequested(requestable)
    }

    private fun openAppSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", appContext.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        (activity ?: appContext).startActivity(intent)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ): Boolean {
        if (requestCode != permissionRequestCode) return false
        val result = pendingPermissionResult ?: return false
        pendingPermissionResult = null
        result.success(getPermissionStatus())
        return true
    }

    private fun requiredRuntimePermissions(): List<String> {
        return when {
            Build.VERSION.SDK_INT >= 31 -> listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
            Build.VERSION.SDK_INT >= 23 -> listOf(Manifest.permission.ACCESS_FINE_LOCATION)
            else -> emptyList()
        }
    }

    private fun hasPermission(permission: String): Boolean {
        if (Build.VERSION.SDK_INT < 23) return true
        return appContext.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    }

    private fun isPermissionRequestBlocked(permission: String): Boolean {
        if (Build.VERSION.SDK_INT < 23 || hasPermission(permission)) return false
        val currentActivity = activity ?: return false
        return isRuntimePermissionRequestBlocked(
            sdkInt = Build.VERSION.SDK_INT,
            hasPermission = false,
            wasRequestedBefore = wasPermissionRequested(permission),
            shouldShowRequestPermissionRationale =
                currentActivity.shouldShowRequestPermissionRationale(permission)
        )
    }

    private fun markPermissionsRequested(permissions: List<String>) {
        if (permissions.isEmpty()) return
        prefs.edit().apply {
            for (permission in permissions) {
                putBoolean(permissionRequestedKey(permission), true)
            }
        }.apply()
    }

    private fun wasPermissionRequested(permission: String): Boolean {
        return prefs.getBoolean(permissionRequestedKey(permission), false)
    }

    private fun permissionRequestedKey(permission: String): String {
        return "$permissionRequestedKeyPrefix$permission"
    }

    private fun hasScanPermission(): Boolean {
        return when {
            Build.VERSION.SDK_INT >= 31 -> hasPermission(Manifest.permission.BLUETOOTH_SCAN)
            Build.VERSION.SDK_INT >= 23 -> hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
            else -> true
        }
    }

    private fun requiredScanPermission(): String {
        return if (Build.VERSION.SDK_INT >= 31) {
            Manifest.permission.BLUETOOTH_SCAN
        } else {
            Manifest.permission.ACCESS_FINE_LOCATION
        }
    }

    private fun hasAdvertisePermission(): Boolean {
        if (Build.VERSION.SDK_INT < 31) return true
        return hasPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
    }

    private fun hasConnectPermission(): Boolean {
        if (Build.VERSION.SDK_INT < 31) return true
        return hasPermission(Manifest.permission.BLUETOOTH_CONNECT)
    }

    // MARK: - Advertise Callback

    private var advertiseCallback: AdvertiseCallback = createAdvertiseCallback()

    private fun createAdvertiseCallback(): AdvertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            clearAdvertiseState(this, errorCode)
        }

        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            synchronized(this@BarnardController) {
                if (advertiseCallback !== this || !isAdvertising) return
                emitDebug("info", "advertise_started", null)
            }
        }
    }

    // MARK: - Scan Callback

    private var scanCallback: ScanCallback? = null

    private fun createScanCallback(): ScanCallback {
        return object : ScanCallback() {
            override fun onScanFailed(errorCode: Int): Unit = synchronized(gattCallback) {
                if (scanCallback !== this || !isScanning) return
                Log.e(TAG, "onScanFailed: errorCode=$errorCode")
                emitError("scan_failed", "errorCode=$errorCode", recoverable = true)
                isScanning = false
                resetPeerDiscoveryState("scan_failed")
                emitState("scan_failed")
            }

            override fun onScanResult(callbackType: Int, result: ScanResult) {
                Log.d(TAG, "onScanResult: ${result.device?.address} name=${result.scanRecord?.deviceName} rssi=${result.rssi}")
                handleScanResult(this, result)
            }

            override fun onBatchScanResults(results: MutableList<ScanResult>) {
                Log.d(TAG, "onBatchScanResults: ${results.size} results")
                for (r in results) handleScanResult(this, r)
            }
        }
    }

    private fun handleScanResult(source: ScanCallback, result: ScanResult) {
        // Keep the Scan decision and queue insertion atomic with GATT, but connect
        // on this turn, after releasing the monitor.
        if (queueScanResult(source, result)) pumpConnectQueue()
    }

    private fun queueScanResult(source: ScanCallback, result: ScanResult): Boolean = synchronized(gattCallback) {
        if (scanCallback !== source || !isScanning) return false
        val device = result.device ?: return false
        val address = device.address ?: return false
        if (!isBarnardScanResult(result)) {
            emitDebug(
                "trace",
                "scan_ignored",
                mapOf(
                    "address" to address,
                    "name" to result.scanRecord?.deviceName,
                    "hasService" to (result.scanRecord?.serviceUuids?.any { it.uuid == serviceUuid } == true),
                    "isConnectable" to isConnectableResult(result),
                )
            )
            return false
        }
        val nowMs = System.currentTimeMillis()
        if (!isUsableRssi(result.rssi)) {
            emitDebug("trace", "ble_discovery_rssi_unavailable", mapOf(
                "id" to address,
                "rssi" to result.rssi,
                "name" to result.scanRecord?.deviceName
            ))
            return false
        }
        if (!allowDuplicates) {
            val last = discoveredAt[address]
            if (last != null && nowMs - last < 2_000) return false
        }
        discoveredRssi[address] = result.rssi
        discoveredAt[address] = nowMs
        if (isDebugBuild()) {
            result.scanRecord?.deviceName?.let { name ->
                if (name.isNotEmpty()) lastDiscoveryNameById[address] = name
            }
        }

        emitDebug("trace", "ble_discovery_result", mapOf(
            "id" to address,
            "rssi" to result.rssi,
            "name" to result.scanRecord?.deviceName
        ))

        val knownPeer = knownPeers[address]
        if (knownPeer != null) {
            val currentEnin = currentEnin(nowMs).toLong()
            if (BarnardV2Policy.shouldEmitRssiUpdate(knownPeer.enin, currentEnin)) {
                emitRssiUpdate(address, result.rssi, nowMs)
                return false
            } else {
                knownPeers.remove(address)
                emitDebug("trace", "known_peer_rpid_expired", mapOf(
                    "address" to address,
                    "cachedEnin" to knownPeer.enin,
                    "currentEnin" to currentEnin,
                ))
            }
        } else if (isResolutionBackedOff(address, nowMs)) {
            emitResolutionBackoff(address, nowMs)
            return false
        }
        queueConnectLocked(device)
    }

    private fun isBarnardScanResult(result: ScanResult): Boolean {
        val record = result.scanRecord ?: return false
        val uuids = record.serviceUuids
        val hasService = uuids?.any { it.uuid == serviceUuid } == true
        val name = record.deviceName
        val isBnrd = name == "BNRD" || (isDebugBuild() && name?.startsWith("BND-") == true)
        Log.d(TAG, "isBarnardScanResult: addr=${result.device?.address} name=$name hasService=$hasService isBnrd=$isBnrd uuids=$uuids")
        if (hasService) return true
        if (isBnrd) return true
        return false
    }

    private fun isConnectableResult(result: ScanResult): Boolean {
        return if (Build.VERSION.SDK_INT >= 26) {
            result.isConnectable
        } else {
            true
        }
    }

    // MARK: - Connection Queue

    private fun enqueueConnect(device: BluetoothDevice) {
        if (synchronized(gattCallback) { queueConnectLocked(device) }) pumpConnectQueue()
    }

    // A reset cannot cancel an already dispatched Handler task.
    private fun enqueueRetry(token: Any, device: BluetoothDevice) {
        val queued = synchronized(gattCallback) {
            token === retryToken && isScanning && queueConnectLocked(device)
        }
        if (queued) pumpConnectQueue()
    }

    private fun queueConnectLocked(device: BluetoothDevice): Boolean {
        val address = device.address ?: return false
        val nowMs = System.currentTimeMillis()
        if (isResolutionBackedOff(address, nowMs) && !boundaryRetryOverrides.remove(address)) {
            emitResolutionBackoff(address, nowMs)
            return false
        }
        if (connectQueue.any { it.address == address }) return false
        if (activeGatt?.device?.address == address || pendingConnect?.device?.address == address) return false

        if (connectQueue.size >= maxConnectQueue) {
            emitDebug("warn", "connect_queue_full", mapOf("max" to maxConnectQueue))
            return false
        }
        connectQueue.add(device)
        return true
    }

    private fun claimConnection(): PendingConnection? = synchronized(gattCallback) {
        if (activeGatt != null || pendingConnect != null) return null
        if (connectQueue.isEmpty()) return null
        val nowMs = System.currentTimeMillis()
        var shortestWaitMs = Long.MAX_VALUE
        val index = connectQueue.indexOfFirst {
            val last = lastConnectAttemptAtMs[it.address] ?: return@indexOfFirst true
            val remainingMs = cooldownPerPeerMs - (nowMs - last)
            shortestWaitMs = minOf(shortestWaitMs, remainingMs)
            remainingMs <= 0
        }
        if (index < 0) {
            mainHandler.postDelayed({ pumpConnectQueue() }, shortestWaitMs)
            return null
        }
        val device = connectQueue.removeAt(index)
        val key = device.address ?: ""
        if (!hasConnectPermission()) {
            emitConstraint("permission_denied", "Missing BLUETOOTH_CONNECT permission", requiredAction = "grant_permission")
            return null
        }
        lastConnectAttemptAtMs[key] = nowMs
        peripheralReadValues[key] = GattReadValues()

        PendingConnection(device).also { pendingConnect = it }
    }

    @SuppressLint("MissingPermission")
    private fun pumpConnectQueue() {
        // Scan and GATT callbacks can already hold the monitor. Leave it before connectGatt.
        if (Thread.holdsLock(gattCallback)) {
            mainHandler.post { pumpConnectQueue() }
            return
        }
        val pending = claimConnection() ?: return
        val device = pending.device
        val key = device.address ?: ""
        val startedAt = android.os.SystemClock.uptimeMillis()
        var gatt: BluetoothGatt? = null
        var retired = false
        try {
            gatt = if (Build.VERSION.SDK_INT >= 23) {
                device.connectGatt(appContext, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
            } else {
                @Suppress("DEPRECATION")
                device.connectGatt(appContext, false, gattCallback)
            }
        } finally {
            synchronized(gattCallback) {
                retired = pendingConnect !== pending
                if (!retired) {
                    pendingConnect = null
                    activeGatt = gatt
                    if (gatt == null) peripheralReadValues.remove(key)
                }
            }
        }
        if (retired) {
            gatt?.close()
            return
        }
        emitDebug("trace", "connect_attempt", mapOf("address" to device.address))
        if (gatt != null) armConnectWatchdog(gatt, key, startedAt) else pumpConnectQueue()
    }

    @SuppressLint("MissingPermission")
    private fun armConnectWatchdog(gatt: BluetoothGatt, address: String, startedAt: Long) {
        synchronized(gattCallback) {
            if (activeGatt !== gatt) return
            cancelConnectWatchdog()
            val task = object : Runnable {
                override fun run() {
                    gattCallback.onExchangeTimeout(gatt, address, this)
                }
            }
            connectWatchdog = task
            mainHandler.postAtTime(task, startedAt + connectTimeoutMs)
        }
    }

    private fun cancelConnectWatchdog() {
        connectWatchdog?.let { mainHandler.removeCallbacks(it) }
        connectWatchdog = null
    }

    private fun clearResolutionBackoff(address: String) {
        resolutionBackoffUntilMs.remove(address)
        boundaryRetryOverrides.remove(address)
        usedBoundaryRetryOverrides.remove(address)
    }

    private fun isResolutionBackedOff(address: String, nowMs: Long): Boolean {
        val until = resolutionBackoffUntilMs[address] ?: return false
        if (nowMs < until) return true
        clearResolutionBackoff(address)
        return false
    }

    private fun emitResolutionBackoff(address: String, nowMs: Long) {
        val until = resolutionBackoffUntilMs[address] ?: return
        emitDebug(
            "trace",
            "gatt_resolution_backoff",
            mapOf(
                "address" to address,
                "remainingMs" to (until - nowMs).coerceAtLeast(0),
            )
        )
    }

    private fun markGattResolutionFailed(
        address: String,
        reason: String,
        recoverable: Boolean,
        extra: Map<String, Any?> = emptyMap()
    ) {
        if (address.isEmpty()) return
        if (peripheralReadValues[address]?.resolved == true) return
        val backoffMs = if (recoverable) resolutionFailureBackoffMs else resolutionRejectedBackoffMs
        // A disconnect error after a refused RPID must not shorten its backoff.
        val now = System.currentTimeMillis()
        val previousDeadline = resolutionBackoffUntilMs[address] ?: 0L
        if (now >= previousDeadline) usedBoundaryRetryOverrides.remove(address)
        val deadline = (now + backoffMs).coerceAtLeast(previousDeadline)
        resolutionBackoffUntilMs[address] = deadline
        boundaryRetryOverrides.remove(address)
        emitDebug(
            if (recoverable) "warn" else "info",
            "gatt_resolution_failed",
            mapOf(
                "address" to address,
                "reason" to reason,
                "recoverable" to recoverable,
                "backoffMs" to deadline - now,
            ) + extra
        )
    }

    // MARK: - GATT Exchange Logic (Central, v2 flow)

    @SuppressLint("MissingPermission")
    private fun finishConnection(gatt: BluetoothGatt) {
        val address = gatt.device?.address ?: ""
        peripheralReadValues.remove(address)
        lastDiscoveryNameById.remove(address)
        gatt.disconnect()
    }

    private fun retryAfterRpidBoundaryCrossing(gatt: BluetoothGatt, address: String) {
        if (!boundaryRetryBudget.consume(address)) {
            markGattResolutionFailed(
                address = address,
                reason = "rpid_boundary_retry_exhausted",
                recoverable = true,
                extra = mapOf("maxRetries" to boundaryRetryBudget.maxRetries)
            )
            finishConnection(gatt)
            return
        }
        val device = gatt.device
        lastConnectAttemptAtMs.remove(address)
        if (device != null) {
            pendingBoundaryRetryDevices[address] = device
        }
        finishConnection(gatt)
    }

    private fun schedulePendingBoundaryRetry(address: String) {
        val device = pendingBoundaryRetryDevices.remove(address) ?: return
        val token = retryToken
        mainHandler.postAtTime(
            { enqueueRetry(token, device) },
            token,
            android.os.SystemClock.uptimeMillis() + BarnardCrypto.rpidBoundaryRetryDelayMs
        )
    }

    @SuppressLint("MissingPermission")
    private fun releaseConnection(gatt: BluetoothGatt) {
        if (activeGatt !== gatt) return
        cancelConnectWatchdog()
        val address = gatt.device.address
        peripheralReadValues.remove(address)
        lastDiscoveryNameById.remove(address)
        gatt.close()
        activeGatt = null
        schedulePendingBoundaryRetry(address)
        pumpConnectQueue()
    }

    private val gattCallback = object : BluetoothGattCallback() {
        @Synchronized
        fun onExchangeTimeout(gatt: BluetoothGatt, address: String, watchdog: Runnable) {
            if (activeGatt !== gatt || connectWatchdog !== watchdog) return
            emitDebug("warn", "connect_timeout", mapOf("address" to address, "ms" to connectTimeoutMs))
            val values = peripheralReadValues[address]
            if (values?.waitingForDisplayId == true) {
                emitDebug("warn", "gatt_b003_read_failed", mapOf("address" to address, "reason" to "timeout"))
                completeGattExchange(gatt, releaseNow = true)
                return
            }
            if (values != null) {
                markGattResolutionFailed(address, "connect_timeout", recoverable = true)
            }
            releaseConnection(gatt)
        }

        @Synchronized
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (activeGatt !== gatt) {
                emitDebug("trace", "stale_connection_callback_ignored", mapOf(
                    "address" to (gatt.device?.address ?: ""),
                    "status" to status,
                    "newState" to newState,
                ))
                return
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                emitError("connect_failed", "status=$status", recoverable = true)
            }
            if ((status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED) &&
                peripheralReadValues[gatt.device.address]?.waitingForDisplayId == true
            ) {
                completeGattExchange(gatt, releaseNow = true)
                return
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                val address = gatt.device?.address ?: ""
                if (peripheralReadValues.containsKey(address)) {
                    markGattResolutionFailed(
                        address = address,
                        reason = "connect_failed",
                        recoverable = true,
                        extra = mapOf("status" to status)
                    )
                }
                releaseConnection(gatt)
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                emitDebug("trace", "connected", mapOf("address" to gatt.device.address))
                if (!gatt.discoverServices()) {
                    markGattResolutionFailed(gatt.device.address, "service_discovery_failed", recoverable = true)
                    emitError("service_discovery_failed", "discoverServices failed", recoverable = true)
                    releaseConnection(gatt)
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                val address = gatt.device.address
                if (peripheralReadValues.containsKey(address)) {
                    markGattResolutionFailed(address, "disconnected", recoverable = true)
                }
                releaseConnection(gatt)
            }
        }

        @SuppressLint("MissingPermission")
        @Synchronized
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (activeGatt !== gatt) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                markGattResolutionFailed(
                    address = gatt.device?.address ?: "",
                    reason = "service_discovery_failed",
                    recoverable = true,
                    extra = mapOf("status" to status)
                )
                emitError("service_discovery_failed", "status=$status", recoverable = true)
                finishConnection(gatt)
                return
            }
            val services = gatt.services.asSequence().filter { it.uuid == serviceUuid }.take(4).toList()
            peripheralReadValues[gatt.device.address]?.services = services
            val svc = services.firstOrNull()
            if (svc == null) {
                markGattResolutionFailed(
                    address = gatt.device?.address ?: "",
                    reason = "service_not_found",
                    recoverable = true
                )
                emitError("service_not_found", "Barnard service not found", recoverable = true)
                finishConnection(gatt)
                return
            }

            // v2 flow: B004 gates B002 -> B003
            readB004ForResolution(gatt, svc)
        }

        @SuppressLint("MissingPermission")
        private fun currentService(gatt: BluetoothGatt): BluetoothGattService? {
            val values = peripheralReadValues[gatt.device.address]
            return values?.services?.getOrNull(values.serviceIndex)
                ?: gatt.services.singleOrNull { it.uuid == serviceUuid }
        }

        @SuppressLint("MissingPermission")
        private fun finishService(gatt: BluetoothGatt, releaseNow: Boolean = false) {
            val address = gatt.device.address
            val values = peripheralReadValues[address]
            if (values != null && values.serviceIndex < values.services.lastIndex) {
                val next = values.serviceIndex + 1
                peripheralReadValues[address] = GattReadValues(
                    services = values.services,
                    serviceIndex = next,
                    resolved = values.resolved,
                )
                armConnectWatchdog(gatt, address, android.os.SystemClock.uptimeMillis())
                readB004ForResolution(gatt, values.services[next])
                return
            }
            if (releaseNow) releaseConnection(gatt) else finishConnection(gatt)
        }

        @SuppressLint("MissingPermission")
        private fun readB004ForResolution(gatt: BluetoothGatt, svc: BluetoothGattService) {
            val eventCodeHashCh = svc.getCharacteristic(eventCodeHashCharUuid)
            if (eventCodeHashCh != null && hasConnectPermission()) {
                if (!gatt.readCharacteristic(eventCodeHashCh)) {
                    markGattResolutionFailed(gatt.device.address, "b004_read_not_started", recoverable = true)
                    finishService(gatt, releaseNow = true)
                }
            } else {
                markGattResolutionFailed(
                    address = gatt.device?.address ?: "",
                    reason = "b004_missing",
                    recoverable = true
                )
                emitDebug("warn", "gatt_b004_missing", mapOf(
                    "address" to (gatt.device?.address ?: "")
                ))
                finishService(gatt)
            }
        }

        override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            val value = characteristic.value ?: ByteArray(0)
            handleCharacteristicRead(gatt, characteristic.uuid, status, value)
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int
        ) {
            handleCharacteristicRead(gatt, characteristic.uuid, status, value)
        }

        @SuppressLint("MissingPermission")
        @Synchronized
        private fun handleCharacteristicRead(gatt: BluetoothGatt, uuid: UUID, status: Int, value: ByteArray) {
            if (activeGatt !== gatt) return
            val address = gatt.device?.address ?: ""
            val svc = currentService(gatt) ?: run {
                finishService(gatt)
                return
            }

            // v2 failure policy: B003 read failure keeps the detection flow alive
            // with detectedDisplayId=null. B002/B004 failures still drop.
            if (status != BluetoothGatt.GATT_SUCCESS) {
                if (uuid == displayIdCharUuid) {
                    emitDebug("warn", "gatt_b003_read_failed", mapOf(
                        "address" to address,
                        "status" to status,
                    ))
                    peripheralReadValues[address]?.detectedDisplayId = null
                    completeGattExchange(gatt)
                    return
                }
                markGattResolutionFailed(
                    address = address,
                    reason = "read_failed",
                    recoverable = true,
                    extra = mapOf(
                        "status" to status,
                        "characteristic" to uuid.toString(),
                    )
                )
                emitError("read_failed", "status=$status uuid=$uuid", recoverable = true)
                finishService(gatt)
                return
            }

            when (uuid) {
                eventCodeHashCharUuid -> {
                    peripheralReadValues[address]?.eventCodeHash = value
                    val matches = eventCodeHashMatches(value)
                    emitDebug("trace", "gatt_read_event_code_hash", mapOf(
                        "address" to address,
                        "bytes" to value.size,
                        "isEmpty" to value.isEmpty(),
                        "matches" to matches
                    ))
                    if (!matches) {
                        markGattResolutionFailed(
                            address = address,
                            reason = "b004_mismatch",
                            recoverable = false,
                            extra = mapOf("bytes" to value.size)
                        )
                        emitDebug("info", "gatt_b004_mismatch", mapOf(
                            "address" to address,
                            "bytes" to value.size
                        ))
                        finishService(gatt)
                        return
                    }
                    val rpidCh = svc.getCharacteristic(rpidCharUuid)
                    if (rpidCh != null && hasConnectPermission()) {
                        peripheralReadValues[address]?.rpidReadStartedAtMs = System.currentTimeMillis()
                        if (!gatt.readCharacteristic(rpidCh)) {
                            markGattResolutionFailed(address, "b002_read_not_started", recoverable = true)
                            finishService(gatt, releaseNow = true)
                        }
                    } else {
                        markGattResolutionFailed(
                            address = address,
                            reason = "b002_missing",
                            recoverable = true
                        )
                        finishService(gatt)
                    }
                }

                rpidCharUuid -> {
                    peripheralReadValues[address]?.rpid = value
                    peripheralReadValues[address]?.rpidReadCompletedAtMs = System.currentTimeMillis()
                    emitDebug("trace", "gatt_read_rpid", mapOf(
                        "address" to address,
                        "bytes" to value.size
                    ))
                    // v2: always read B003 next.
                    val displayIdCh = svc.getCharacteristic(displayIdCharUuid)
                    if (displayIdCh != null && hasConnectPermission()) {
                        peripheralReadValues[address]?.waitingForDisplayId = true
                        if (!gatt.readCharacteristic(displayIdCh)) {
                            emitDebug("warn", "gatt_b003_read_failed", mapOf("address" to address, "reason" to "read_not_started"))
                            val values = peripheralReadValues[address]
                            completeGattExchange(gatt, releaseNow = values == null || values.serviceIndex >= values.services.lastIndex)
                        }
                    } else {
                        emitDebug("warn", "gatt_b003_missing", mapOf(
                            "address" to address,
                        ))
                        completeGattExchange(gatt)
                    }
                }

                displayIdCharUuid -> {
                    if (value.size == 4) {
                        peripheralReadValues[address]?.detectedDisplayId = value
                        emitDebug("trace", "gatt_read_display_id", mapOf(
                            "address" to address,
                            "displayId" to value.toHex(),
                        ))
                    } else {
                        emitDebug("warn", "gatt_b003_invalid_length", mapOf(
                            "address" to address,
                            "length" to value.size,
                        ))
                        peripheralReadValues[address]?.detectedDisplayId = null
                    }
                    completeGattExchange(gatt)
                }
            }
        }

        private fun completeGattExchange(gatt: BluetoothGatt, releaseNow: Boolean = false) {
            val address = gatt.device?.address ?: ""
            val values = peripheralReadValues[address]

            values?.waitingForDisplayId = false
            val rpidData = values?.rpid
            if (rpidData != null) {
                val rssi = discoveredRssi[address] ?: 0
                val completedAtMs = values.rpidReadCompletedAtMs ?: System.currentTimeMillis()
                val stablePeerEnin = BarnardCrypto.stableReadEnin(
                    startedAtMs = values.rpidReadStartedAtMs ?: completedAtMs,
                    completedAtMs = completedAtMs,
                    mode = eninMode,
                    eninSeconds = eninSeconds,
                    beaconChain = beaconChain,
                )
                if (stablePeerEnin == null) {
                    // Only the first supported crossing can bypass this backoff.
                    if (BarnardV2Policy.isSupportedRpid(rpidData) &&
                        isResolutionBackedOff(address, System.currentTimeMillis()) &&
                        usedBoundaryRetryOverrides.add(address)
                    ) {
                        boundaryRetryOverrides.add(address)
                    }
                    emitDebug("warn", "gatt_rpid_read_crossed_enin_boundary", mapOf(
                        "address" to address,
                        "startedAtMs" to values.rpidReadStartedAtMs,
                        "completedAtMs" to completedAtMs,
                    ))
                    retryAfterRpidBoundaryCrossing(gatt, address)
                    if (releaseNow) releaseConnection(gatt)
                    return
                }
                val detectedDisplayIdHex = values.detectedDisplayId?.toHex()
                if (BarnardV2Policy.isSupportedRpid(rpidData)) {
                    emitDetection(completedAtMs, rssi, rpidData, detectedDisplayIdHex, lastDiscoveryNameById[address])
                    knownPeers[address] = KnownPeer(
                        rpidData,
                        stablePeerEnin.toLong(),
                        detectedDisplayIdHex,
                        lastDiscoveryNameById[address]
                    )
                    values.resolved = true
                    clearResolutionBackoff(address)
                } else if (rpidData.size != 17) {
                    markGattResolutionFailed(address, "payload_invalid_length", recoverable = false)
                    emitDebug("warn", "payload_invalid_length", mapOf("length" to rpidData.size))
                } else {
                    markGattResolutionFailed(address, "payload_unsupported_version", recoverable = false)
                    val version = rpidData[0].toInt() and 0xFF
                    emitDebug("warn", "payload_unsupported_version", mapOf("formatVersion" to version))
                }
                boundaryRetryBudget.clear(address)
            }

            if (releaseNow) releaseConnection(gatt) else finishService(gatt)
        }
    }

    // MARK: - GATT Server Callback (v2)

    private inner class GattServerCallback : BluetoothGattServerCallback() {
        @Volatile lateinit var server: BluetoothGattServer

        @SuppressLint("MissingPermission")
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            val success = status == BluetoothGatt.GATT_SUCCESS
            if (!serviceRegistration.complete(server, success)) return
            if (!success) {
                server.close()
                emitError("gatt_service_add_failed", "status=$status", recoverable = true)
                return
            }
            emitDebug("info", "gatt_server_started", mapOf(
                "characteristics" to listOf("RPID", "displayId", "EventCodeHash")
            ))
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic
        ): Unit = synchronized(this@BarnardController) {
            if (!serviceRegistration.owns(server)) return@synchronized

            fun respond(value: ByteArray): Boolean {
                if (offset !in 0..value.size) {
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                    return false
                }
                val slice = if (offset == 0) value else value.copyOfRange(offset, value.size)
                server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
                return true
            }

            when (characteristic.uuid) {
                rpidCharUuid -> {
                    val payload = computePayload(System.currentTimeMillis())
                    if (!respond(payload)) return@synchronized
                    emitDebug(
                        "trace",
                        "gatt_respond_rpid",
                        mapOf(
                            "bytes" to payload.size,
                            "formatVersion" to (payload[0].toInt() and 0xFF),
                        )
                    )
                }

                displayIdCharUuid -> {
                    if (!BarnardV2Policy.shouldServeGattDisplayId(eventCode)) {
                        server.sendResponse(device, requestId, BluetoothGatt.GATT_READ_NOT_PERMITTED, offset, null)
                        emitDebug("trace", "gatt_reject_display_id_read", mapOf(
                            "reason" to "not_joined_to_event"
                        ))
                        return@synchronized
                    }

                    // v2: event-scoped 4-byte SHA256(TEK)[0:4].
                    val displayId = BarnardCrypto.displayId4(currentTek)
                    if (!respond(displayId)) return@synchronized
                    emitDebug("trace", "gatt_respond_display_id", mapOf(
                        "bytes" to displayId.size
                    ))
                }

                eventCodeHashCharUuid -> {
                    val hash = getEventCodeHash()
                    if (!respond(hash)) return@synchronized
                    emitDebug("trace", "gatt_respond_event_code_hash", mapOf(
                        "bytes" to hash.size,
                        "isEmpty" to hash.isEmpty()
                    ))
                }

                else -> {
                    server.sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            // v2 has no writable characteristics.
            if (serviceRegistration.registered !== server) return
            if (responseNeeded) {
                server.sendResponse(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, offset, null)
            }
            emitDebug("warn", "gatt_write_rejected", mapOf(
                "uuid" to characteristic.uuid.toString(),
            ))
        }
    }
}

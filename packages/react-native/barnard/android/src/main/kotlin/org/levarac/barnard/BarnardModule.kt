package org.levarac.barnard

import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.core.DeviceEventManagerModule
import com.facebook.react.modules.core.PermissionAwareActivity
import com.facebook.react.modules.core.PermissionListener

class BarnardModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext),
    PermissionListener {
    private companion object {
        const val permissionRequestCode = 0xB4D
    }

    private var controller: BarnardController? = null
    private var pendingPermissionPromise: Promise? = null

    init {
        setupController(reactContext)
    }

    private fun setupController(context: ReactApplicationContext) {
        val ctrl = BarnardController(context.applicationContext)

        ctrl.onEvent = { eventName, payload ->
            sendEvent(context, eventName, payload)
        }

        ctrl.onDebugEvent = { eventName, payload ->
            sendEvent(context, eventName, payload)
        }

        controller = ctrl
    }

    private fun sendEvent(context: ReactApplicationContext, eventName: String, params: WritableMap) {
        context
            .getJSModule(DeviceEventManagerModule.RCTDeviceEventEmitter::class.java)
            .emit(eventName, params)
    }

    override fun getName(): String {
        return "Barnard"
    }

    @ReactMethod
    fun addListener(eventName: String) {
    }

    @ReactMethod
    fun removeListeners(count: Int) {
    }

    @ReactMethod
    fun getCapabilities(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getCapabilities())
        } catch (e: Exception) {
            promise.reject("E_GET_CAPABILITIES", e.message, e)
        }
    }

    @ReactMethod
    fun getState(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getState())
        } catch (e: Exception) {
            promise.reject("E_GET_STATE", e.message, e)
        }
    }

    @ReactMethod
    fun getPermissionStatus(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getPermissionStatus(currentActivity))
        } catch (e: Exception) {
            promise.reject("E_GET_PERMISSION_STATUS", e.message, e)
        }
    }

    // The module thread and the Activity result can both finish a request.
    // Transfer ownership under the monitor, then call the Activity or Promise outside it.
    @Synchronized
    private fun claimPermissionPromise(promise: Promise): Boolean {
        if (pendingPermissionPromise != null) return false
        pendingPermissionPromise = promise
        return true
    }

    @Synchronized
    private fun takePermissionPromise(expected: Promise? = null): Promise? {
        if (expected != null && pendingPermissionPromise !== expected) return null
        return pendingPermissionPromise.also { pendingPermissionPromise = null }
    }

    @ReactMethod
    fun requestPermissions(promise: Promise) {
        var claimed = false
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            val missing = ctrl.requiredRuntimePermissions().filter { !ctrl.hasPermission(it) }
            if (missing.isEmpty()) {
                finishPermissionRequest()
                promise.resolve(ctrl.getPermissionStatus(currentActivity))
                return
            }
            val activeActivity = currentActivity
            val requestable = missing.filterNot { ctrl.isPermissionRequestBlocked(it, activeActivity) }
            if (requestable.isEmpty()) {
                promise.resolve(ctrl.getPermissionStatus(activeActivity))
                return
            }

            val permissionActivity = activeActivity as? PermissionAwareActivity
            if (permissionActivity == null) {
                promise.reject(
                    "E_NO_ACTIVITY",
                    "requestPermissions requires a PermissionAwareActivity"
                )
                return
            }
            claimed = claimPermissionPromise(promise)
            if (!claimed) {
                promise.reject(
                    "E_PERMISSION_REQUEST_IN_PROGRESS",
                    "A Barnard permission request is already in progress"
                )
                return
            }

            permissionActivity.requestPermissions(
                requestable.toTypedArray(),
                permissionRequestCode,
                PermissionListener { code, _, _ ->
                    code == permissionRequestCode && finishPermissionRequest(promise)
                }
            )
            ctrl.markPermissionsRequested(requestable)
        } catch (e: Exception) {
            if (!claimed || takePermissionPromise(promise) != null) {
                promise.reject("E_REQUEST_PERMISSIONS", e.message, e)
            }
        }
    }

    @ReactMethod
    fun openAppSettings(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            ctrl.openAppSettings()
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_OPEN_APP_SETTINGS", e.message, e)
        }
    }

    @ReactMethod
    fun configure(config: ReadableMap?, promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            val mode = when (if (config?.hasKey("eninMode") == true) config.getString("eninMode") else null) {
                "beaconSlot" -> BarnardCrypto.EninMode.BEACON_SLOT
                else -> BarnardCrypto.EninMode.FIXED_LENGTH
            }
            val eninSeconds = if (config?.hasKey("eninSeconds") == true) {
                config.getDouble("eninSeconds").toLong()
            } else {
                300L
            }
            val beaconMap = if (config?.hasKey("beaconChain") == true) {
                config.getMap("beaconChain")
            } else {
                null
            }
            val beaconChain = BarnardCrypto.BeaconChainConfig(
                chainId = if (beaconMap?.hasKey("chainId") == true) {
                    beaconMap.getString("chainId") ?: "mainnet"
                } else {
                    "mainnet"
                },
                genesisUnixSeconds = if (beaconMap?.hasKey("genesisUnixSeconds") == true) {
                    beaconMap.getDouble("genesisUnixSeconds").toLong()
                } else {
                    1606824023L
                },
                slotSeconds = if (beaconMap?.hasKey("slotSeconds") == true) {
                    beaconMap.getDouble("slotSeconds").toLong()
                } else {
                    12L
                },
            )
            val eventCode = if (config?.hasKey("eventCode") == true) {
                config.getString("eventCode")
            } else {
                null
            }
            ctrl.configure(mode, eninSeconds, beaconChain, eventCode)
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_CONFIGURE", e.message, e)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ): Boolean = requestCode == permissionRequestCode && finishPermissionRequest()

    private fun finishPermissionRequest(expected: Promise? = null): Boolean {
        val promise = takePermissionPromise(expected) ?: return false
        val ctrl = controller
        if (ctrl == null) {
            promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
            return true
        }
        val status = try {
            ctrl.getPermissionStatus(currentActivity)
        } catch (e: Exception) {
            promise.reject("E_REQUEST_PERMISSIONS", e.message, e)
            return true
        }
        promise.resolve(status)
        return true
    }

    // MARK: - v2 API

    @ReactMethod
    fun getCurrentEventCode(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getCurrentEventCode())
        } catch (e: Exception) {
            promise.reject("E_GET_CURRENT_EVENT_CODE", e.message, e)
        }
    }

    @ReactMethod
    fun getMyDisplayId(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getMyDisplayId())
        } catch (e: Exception) {
            promise.reject("E_GET_MY_DISPLAY_ID", e.message, e)
        }
    }

    @ReactMethod
    fun getCurrentRpi(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.getCurrentRpi())
        } catch (e: Exception) {
            promise.reject("E_GET_CURRENT_RPI", e.message, e)
        }
    }

    @ReactMethod
    fun getCurrentEnin(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            // ENIN fits in Int32 for the next ~40 000 years; promote to
            // Double only at the bridge to match JS number semantics.
            promise.resolve(ctrl.getCurrentEnin().toDouble())
        } catch (e: Exception) {
            promise.reject("E_GET_CURRENT_ENIN", e.message, e)
        }
    }

    /**
     * @deprecated barnard#63: exposing the raw TEK lets anyone derive every
     * RPID and the displayId for it. Use BarnardIdentityModule.proveRpidOwnership
     * instead. Retained (not removed) for backward compatibility.
     */
    @Deprecated("Use BarnardIdentityModule.proveRpidOwnership instead (barnard#63)")
    @ReactMethod
    fun exportCurrentTek(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            promise.resolve(ctrl.exportCurrentTek())
        } catch (e: Exception) {
            promise.reject("E_EXPORT_CURRENT_TEK", e.message, e)
        }
    }

    @ReactMethod
    fun startScan(config: ReadableMap?, promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            val allowDuplicates = if (config?.hasKey("allowDuplicates") == true) {
                config.getBoolean("allowDuplicates")
            } else {
                true
            }
            ctrl.startScan(allowDuplicates)
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_START_SCAN", e.message, e)
        }
    }

    @ReactMethod
    fun stopScan(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            ctrl.stopScan()
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_STOP_SCAN", e.message, e)
        }
    }

    @ReactMethod
    fun startAdvertise(config: ReadableMap?, promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            val formatVersion = if (config?.hasKey("formatVersion") == true) {
                config.getInt("formatVersion")
            } else {
                1
            }
            ctrl.startAdvertise(formatVersion)
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_START_ADVERTISE", e.message, e)
        }
    }

    @ReactMethod
    fun stopAdvertise(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            ctrl.stopAdvertise()
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_STOP_ADVERTISE", e.message, e)
        }
    }

    @ReactMethod
    fun startAuto(config: ReadableMap?, promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }

            var allowDuplicates = true
            var formatVersion = 1

            if (config?.hasKey("scan") == true) {
                val scan = config.getMap("scan")
                if (scan?.hasKey("allowDuplicates") == true) {
                    allowDuplicates = scan.getBoolean("allowDuplicates")
                }
            }

            if (config?.hasKey("advertise") == true) {
                val advertise = config.getMap("advertise")
                if (advertise?.hasKey("formatVersion") == true) {
                    formatVersion = advertise.getInt("formatVersion")
                }
            }

            val wasScanning = ctrl.getState().getBoolean("isScanning")
            val wasAdvertising = ctrl.getState().getBoolean("isAdvertising")

            ctrl.startScan(allowDuplicates)
            ctrl.startAdvertise(formatVersion)

            val nowScanning = ctrl.getState().getBoolean("isScanning")
            val nowAdvertising = ctrl.getState().getBoolean("isAdvertising")

            val result = Arguments.createMap()
            result.putBoolean("scanningStarted", !wasScanning && nowScanning)
            result.putBoolean("advertisingStarted", !wasAdvertising && nowAdvertising)
            result.putArray("issues", Arguments.createArray())

            promise.resolve(result)
        } catch (e: Exception) {
            promise.reject("E_START_AUTO", e.message, e)
        }
    }

    @ReactMethod
    fun stopAuto(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            ctrl.stopScan()
            ctrl.stopAdvertise()
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_STOP_AUTO", e.message, e)
        }
    }

    @ReactMethod
    fun joinEvent(eventCode: String?, promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            if (eventCode.isNullOrBlank()) {
                promise.reject("E_INVALID_ARGUMENT", "eventCode required")
                return
            }
            ctrl.joinEvent(eventCode)
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_JOIN_EVENT", e.message, e)
        }
    }

    @ReactMethod
    fun leaveEvent(promise: Promise) {
        try {
            val ctrl = controller ?: run {
                promise.reject("E_NOT_INITIALIZED", "Controller not initialized")
                return
            }
            ctrl.leaveEvent()
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_LEAVE_EVENT", e.message, e)
        }
    }

    @ReactMethod
    fun dispose(promise: Promise) {
        try {
            controller?.dispose()
            controller = null
            promise.resolve(null)
        } catch (e: Exception) {
            promise.reject("E_DISPOSE", e.message, e)
        }
    }

    override fun onCatalystInstanceDestroy() {
        super.onCatalystInstanceDestroy()
        controller?.dispose()
        controller = null
    }
}

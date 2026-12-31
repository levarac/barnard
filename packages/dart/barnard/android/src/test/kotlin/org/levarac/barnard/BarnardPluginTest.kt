package org.levarac.barnard

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.nio.ByteBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow

@Implements(Activity::class)
internal class PermissionActivityShadow {
    var acceptedCode: Int? = null
    private var first = true

    @Implementation
    fun shouldShowRequestPermissionRationale(permission: String): Boolean = false

    @Implementation
    fun requestPermissions(permissions: Array<String>, requestCode: Int) {
        if (first) {
            first = false
            throw IllegalStateException("Request refused")
        }
        acceptedCode = requestCode
    }
}

@RunWith(RobolectricTestRunner::class)
internal class BarnardPluginTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.getSharedPreferences("barnard", Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
    }

    @Test
    @Config(sdk = [28])
    fun grantWithoutForwardedResultCompletesBothRequests() {
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        val app = Shadows.shadowOf(ApplicationProvider.getApplicationContext<android.app.Application>())
        app.denyPermissions(permission)
        val controller = BarnardController(context, RecordingBinaryMessenger())
        controller.setActivity(org.robolectric.Robolectric.buildActivity(Activity::class.java).create().get())
        val request = MethodCall("requestPermissions", null)
        val first = RecordingResult()
        val second = RecordingResult()
        controller.onMethodCall(request, first)
        assertTrue(first.value == null)
        app.grantPermissions(permission)
        controller.onMethodCall(request, second)
        for (result in listOf(first, second)) {
            assertEquals(emptyList<String>(), (result.value as Map<*, *>)["missingPermissions"])
        }
        assertTrue(!controller.onRequestPermissionsResult(0xB4D, arrayOf(permission), intArrayOf(0)))
    }

    @Test
    @Config(sdk = [28], shadows = [PermissionActivityShadow::class])
    fun rejectedPermissionRequestCanBeRetried() {
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        Shadows.shadowOf(ApplicationProvider.getApplicationContext<android.app.Application>())
            .denyPermissions(permission)
        val activity = Activity()
        val controller = BarnardController(context, RecordingBinaryMessenger())
        controller.setActivity(activity)
        val request = MethodCall("requestPermissions", null)
        val failed = RecordingResult(expectedError = "E_REQUEST_PERMISSIONS")
        controller.onMethodCall(request, failed)
        assertEquals("E_REQUEST_PERMISSIONS", failed.value)
        assertEquals(listOf(permission), controller.getPermissionStatus()["requestablePermissions"])

        val retry = RecordingResult()
        controller.onMethodCall(request, retry)
        val code = requireNotNull(Shadow.extract<PermissionActivityShadow>(activity).acceptedCode)
        assertTrue(controller.onRequestPermissionsResult(
            code, arrayOf(permission), intArrayOf(PackageManager.PERMISSION_DENIED)
        ))
        assertEquals(listOf(permission), (retry.value as Map<*, *>)["blockedPermissions"])
    }

    @Test
    fun onMethodCall_getCapabilities_returnsMap() {
        val messenger = RecordingBinaryMessenger()
        val result = RecordingResult()

        val controller = BarnardController(context, messenger)
        val call = MethodCall("getCapabilities", null)
        controller.onMethodCall(call, result)

        val value = result.value as Map<*, *>
        assertEquals("fixedLength", value["eninMode"])
        assertEquals(300L, value["eninSeconds"])
    }

    @Test
    fun onMethodCall_configure_appliesEventCode() {
        val messenger = RecordingBinaryMessenger()
        val configureResult = RecordingResult()
        val eventCodeResult = RecordingResult()

        val controller = BarnardController(context, messenger)
        controller.onMethodCall(
            MethodCall("configure", mapOf("eventCode" to "CONF-2026")),
            configureResult
        )
        controller.onMethodCall(MethodCall("getCurrentEventCode", null), eventCodeResult)

        assertEquals("CONF-2026", eventCodeResult.value)
    }

    @Test
    fun rpidReadWindowEnin_returnsNullWhenReadCrossesBoundary() {
        val crossedWindow = BarnardCrypto.stableReadEnin(
            startedAtMs = 239_999L,
            completedAtMs = 240_000L,
            eninSeconds = 120L
        )

        assertEquals(null, crossedWindow)
    }

    @Test
    fun rpidReadWindowEnin_returnsCompletionEninWithinBoundary() {
        val sameWindow = BarnardCrypto.stableReadEnin(
            startedAtMs = 240_001L,
            completedAtMs = 359_999L,
            eninSeconds = 120L
        )

        assertEquals(2U, sameWindow)
    }

    @Test
    fun rpidBoundaryRetryDelay_isShorterThanMinimumEninWindow() {
        assertTrue(BarnardCrypto.rpidBoundaryRetryDelayMs < 12_000L)
    }

    @Test
    @Config(sdk = [31])
    fun onMethodCall_getPermissionStatus_returnsStableShape() {
        val messenger = RecordingBinaryMessenger()
        val result = RecordingResult()

        val controller = BarnardController(context, messenger)
        val call = MethodCall("getPermissionStatus", null)
        controller.onMethodCall(call, result)

        val value = result.value as Map<*, *>
        assertTrue(value["platform"] == "android")
        assertTrue(value["permissions"] is Map<*, *>)
        assertTrue(value["requiredPermissions"] is List<*>)
        assertTrue(value["missingPermissions"] is List<*>)
        assertTrue(value["requestablePermissions"] is List<*>)
        assertTrue(value["blockedPermissions"] is List<*>)
        assertTrue(value["canScan"] is Boolean)
        assertTrue(value["canAdvertise"] is Boolean)
    }

    @Test
    @Config(sdk = [31])
    fun onMethodCall_getPermissionStatus_reportsNoBleCapabilityWithoutHardware() {
        // Android Emulator and BLE-less devices do not advertise the
        // FEATURE_BLUETOOTH_LE system feature. Capability flags must reflect
        // that gap independently of permission grants so host apps can hide
        // BLE-only UI on these devices. See issue #57.
        Shadows.shadowOf(context.packageManager)
            .setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, false)

        val messenger = RecordingBinaryMessenger()
        val result = RecordingResult()

        val controller = BarnardController(context, messenger)
        val call = MethodCall("getPermissionStatus", null)
        controller.onMethodCall(call, result)

        val value = result.value as Map<*, *>
        assertEquals(false, value["canScan"])
        assertEquals(false, value["canAdvertise"])
    }

    private class RecordingBinaryMessenger : BinaryMessenger {
        private val handlers: MutableMap<String, BinaryMessenger.BinaryMessageHandler?> = mutableMapOf()

        override fun send(channel: String, message: ByteBuffer?) = Unit

        override fun send(
            channel: String,
            message: ByteBuffer?,
            callback: BinaryMessenger.BinaryReply?
        ) = Unit

        override fun setMessageHandler(
            channel: String,
            handler: BinaryMessenger.BinaryMessageHandler?
        ) {
            handlers[channel] = handler
        }
    }

    internal class RecordingResult(private val expectedError: String? = null) : MethodChannel.Result {
        var value: Any? = null

        override fun success(result: Any?) {
            value = result
        }

        override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
            if (expectedError == null) throw AssertionError("Unexpected error: $errorCode $errorMessage")
            assertEquals(expectedError, errorCode)
            value = errorCode
        }

        override fun notImplemented() {
            throw AssertionError("Unexpected notImplemented")
        }
    }
}

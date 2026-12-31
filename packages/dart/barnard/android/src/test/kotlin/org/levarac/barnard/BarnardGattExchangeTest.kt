// Use of this source code is governed by a BSD-style license.

package org.levarac.barnard

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.flutter.plugin.common.MethodCall
import java.util.UUID
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowBluetoothAdapter
import org.robolectric.shadows.ShadowBluetoothGatt
import org.robolectric.shadows.ShadowBluetoothGattServer

// Delay the registration result until the test delivers onServiceAdded.
@Implements(BluetoothGattServer::class)
internal class PendingGattServer : ShadowBluetoothGattServer() {
    @Implementation
    fun addService(service: BluetoothGattService): Boolean = true
}

@Implements(BluetoothGatt::class)
internal class PendingGattRead : ShadowBluetoothGatt() {
    val requested = mutableListOf<BluetoothGattCharacteristic>()

    @Implementation
    fun readCharacteristic(characteristic: BluetoothGattCharacteristic): Boolean {
        requested.add(characteristic)
        return true
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28])
internal class BarnardGattExchangeTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val controller = BarnardController(context, SilentBinaryMessenger())
    private val device = BluetoothAdapter.getDefaultAdapter().getRemoteDevice("02:00:00:00:00:01")
    private val gatt = ShadowBluetoothGatt.newInstance(device)
    private val shadow = Shadow.extract<ShadowBluetoothGatt>(gatt)
    private fun field(name: String) = controller.javaClass.getDeclaredField(name).apply { isAccessible = true }

    private val callback = field("gattCallback").get(controller) as BluetoothGattCallback
    private val service = BluetoothGattService(field("serviceUuid").get(controller) as UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)

    private fun connected() {
        field("activeGatt").set(controller, gatt)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
    }

    private fun characteristic(name: String) = BluetoothGattCharacteristic(field(name).get(controller) as UUID, 0, 0)

    // No PROPERTY_READ, so Android refuses the next read without a callback.
    private fun rejectRead(name: String) {
        service.addCharacteristic(characteristic(name))
        shadow.addDiscoverableService(service)
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
    }

    @Suppress("UNCHECKED_CAST")
    private fun beginServices(count: Int, vararg names: String): List<BluetoothGattCharacteristic> {
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        repeat(count) {
            val svc = BluetoothGattService(service.uuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            for (name in names) svc.addCharacteristic(characteristic(name))
            shadow.addDiscoverableService(svc)
        }
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
        callback.onServicesDiscovered(gatt, BluetoothGatt.GATT_SUCCESS)
        assertEquals(count, gatt.services.size)
        return (shadow as PendingGattRead).requested
    }

    private fun respond(ch: BluetoothGattCharacteristic, value: ByteArray) {
        ch.setValue(value)
        callback.onCharacteristicRead(gatt, ch, BluetoothGatt.GATT_SUCCESS)
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    @Suppress("UNCHECKED_CAST")
    fun boundaryRetryBypassesEachRefusalBackoffOnlyOnce() {
        field("isScanning").setBoolean(controller, true)
        val enqueue = controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java
        ).apply { isAccessible = true }
        val backoff = field("resolutionBackoffUntilMs").get(controller) as MutableMap<String, Long>
        val active = field("activeGatt")
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())

        fun disconnectAcrossBoundary(refuseFirst: Boolean) {
            val connection = active.get(controller) as BluetoothGatt
            val pending = Shadow.extract<PendingGattRead>(connection)
            repeat(if (refuseFirst) 2 else 1) {
                val svc = BluetoothGattService(service.uuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
                for (name in listOf("eventCodeHashCharUuid", "rpidCharUuid", "displayIdCharUuid")) {
                    svc.addCharacteristic(characteristic(name))
                }
                pending.addDiscoverableService(svc)
            }
            pending.setGattCallback(object : BluetoothGattCallback() {})
            callback.onConnectionStateChange(connection, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
            callback.onServicesDiscovered(connection, BluetoothGatt.GATT_SUCCESS)
            fun reply(value: ByteArray) {
                val ch = pending.requested.last()
                ch.setValue(value)
                callback.onCharacteristicRead(connection, ch, BluetoothGatt.GATT_SUCCESS)
            }
            if (refuseFirst) reply(byteArrayOf(1))
            reply(byteArrayOf())
            reply(ByteArray(17) { 1 })
            val attempts = field("peripheralReadValues").get(controller) as Map<*, *>
            val read = checkNotNull(attempts[device.address])
            read.javaClass.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(read, 1_799_000L)
            read.javaClass.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(read, 1_800_000L)
            callback.onConnectionStateChange(connection, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
            assertNull(active.get(controller))
            main.idleFor(BarnardCrypto.rpidBoundaryRetryDelayMs, TimeUnit.MILLISECONDS)
        }

        enqueue.invoke(controller, device)
        disconnectAcrossBoundary(refuseFirst = true)
        val deadline = checkNotNull(backoff[device.address])
        assertEquals(device, (active.get(controller) as BluetoothGatt).device)
        assertTrue((field("boundaryRetryOverrides").get(controller) as Set<*>).isEmpty())

        disconnectAcrossBoundary(refuseFirst = false)
        assertNull(active.get(controller))
        assertEquals(deadline, backoff[device.address])

        backoff[device.address] = System.currentTimeMillis() - 1
        enqueue.invoke(controller, device)
        assertNull(backoff[device.address])
        disconnectAcrossBoundary(refuseFirst = true)
        assertTrue(checkNotNull(backoff[device.address]) > System.currentTimeMillis())
        assertEquals(device, (active.get(controller) as BluetoothGatt).device)
        assertTrue((field("boundaryRetryOverrides").get(controller) as Set<*>).isEmpty())
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun mismatchThenMatchReadsSecondServiceAndClearsBackoff() {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid")
        val hash = field("eventCodeHashCharUuid").get(controller) as UUID
        assertSame(gatt.services[0].getCharacteristic(hash), reads.single())
        respond(reads.single(), byteArrayOf(1))
        val backoff = field("resolutionBackoffUntilMs").get(controller) as Map<*, *>
        assertTrue(backoff.containsKey(device.address))
        assertEquals(2, reads.size)
        assertSame(gatt.services[1].getCharacteristic(hash), reads.last())
        respond(reads.last(), byteArrayOf())
        assertSame(gatt.services[1].getCharacteristic(field("rpidCharUuid").get(controller) as UUID), reads.last())
        respond(reads.last(), ByteArray(17) { 1 })
        assertEquals(3, reads.size)
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull(backoff[device.address])
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun matchThenMismatchKeepsResolution() {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid")
        respond(reads.single(), byteArrayOf())
        respond(reads.last(), ByteArray(17) { 1 })
        assertEquals(3, reads.size)
        respond(reads.last(), byteArrayOf(1))
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun connectionReadsAtMostFourServices() {
        val reads = beginServices(6, "eventCodeHashCharUuid")
        repeat(4) { index ->
            assertEquals(index + 1, reads.size)
            assertSame(gatt.services[index], reads.last().service)
            respond(reads.last(), byteArrayOf(1))
        }
        assertEquals(4, reads.size)
        assertTrue((field("peripheralReadValues").get(controller) as Map<*, *>).isEmpty())
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun secondServiceIgnoresFirstWatchdogAndGetsEightSeconds() {
        val reads = beginServices(2, "eventCodeHashCharUuid")
        armWatchdog()
        val first = field("connectWatchdog").get(controller) as Runnable
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        main.idleFor(7, TimeUnit.SECONDS)
        respond(reads.single(), byteArrayOf(1))
        assertEquals(2, reads.size)
        first.run()
        main.idleFor(7, TimeUnit.SECONDS)
        assertSame(gatt, field("activeGatt").get(controller))
        main.idleFor(1, TimeUnit.SECONDS)
        assertNull(field("activeGatt").get(controller))
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun boundaryCrossingStopsBeforeNextServiceAndRetriesAfterFailedDisconnect() {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid", "displayIdCharUuid")
        respond(reads.single(), byteArrayOf())
        respond(reads.last(), ByteArray(17) { 1 })
        val attempts = field("peripheralReadValues").get(controller) as Map<*, *>
        val pending = checkNotNull(attempts[device.address])
        pending.javaClass.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(pending, 1_799_000L)
        pending.javaClass.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(pending, 1_800_000L)
        respond(reads.last(), ByteArray(4))
        assertEquals(3, reads.size)
        assertTrue(attempts.isEmpty())
        assertNull((field("knownPeers").get(controller) as Map<*, *>)[device.address])
        field("isScanning").setBoolean(controller, true)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
            .idleFor(BarnardCrypto.rpidBoundaryRetryDelayMs, TimeUnit.MILLISECONDS)
        assertEquals(device, (field("activeGatt").get(controller) as BluetoothGatt).device)
    }

    @Test
    fun rejectedEventCodeHashReadReleasesSlot() {
        rejectRead("eventCodeHashCharUuid")
        callback.onServicesDiscovered(gatt, BluetoothGatt.GATT_SUCCESS)
        assertTrue(shadow.isClosed)
    }

    @Test
    fun rejectedRpidReadReleasesSlot() {
        rejectRead("rpidCharUuid")
        callback.onCharacteristicRead(gatt, characteristic("eventCodeHashCharUuid"), BluetoothGatt.GATT_SUCCESS)
        assertTrue(shadow.isClosed)
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun rejectedDisplayIdReadKeepsDetectionAndReleasesSlot() {
        rejectRead("displayIdCharUuid")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        val rpid = ByteArray(17).apply { this[0] = 1 }
        val characteristic = characteristic("rpidCharUuid").apply { setValue(rpid) }
        callback.onCharacteristicRead(gatt, characteristic, BluetoothGatt.GATT_SUCCESS)
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertTrue(shadow.isClosed)
    }

    @Test
    @Suppress("DEPRECATION", "UNCHECKED_CAST")
    fun scanWaitsForGattBeforeExpiringBackoffOrRecordingRssi() {
        val scan = controller.javaClass.getDeclaredMethod("createScanCallback")
            .apply { isAccessible = true }.invoke(controller) as ScanCallback
        field("scanCallback").set(controller, scan)
        field("isScanning").setBoolean(controller, true)
        val record = ScanRecord::class.java.getDeclaredMethod("parseFromBytes", ByteArray::class.java)
            .apply { isAccessible = true }.invoke(null, byteArrayOf(5, 9) + "BNRD".toByteArray()) as ScanRecord
        val result = ScanResult(device, record, -55, 1L)
        val deadlines = field("resolutionBackoffUntilMs").get(controller) as MutableMap<String, Long>
        val rssi = field("discoveredRssi").get(controller) as Map<String, Int>
        deadlines[device.address] = 0L

        whileBlockedBy(callback, { scan.onScanResult(1, result) }) {
            assertNull(rssi[device.address])
            assertEquals(0L, deadlines.getValue(device.address))
            // The in-flight GATT failure extends the deadline before Scan may decide.
            deadlines[device.address] = Long.MAX_VALUE
        }

        assertEquals(-55, rssi.getValue(device.address))
        assertEquals(Long.MAX_VALUE, deadlines.getValue(device.address))
        assertNull(field("activeGatt").get(controller))
        assertTrue((field("connectQueue").get(controller) as Collection<*>).isEmpty())
    }

    @Test
    fun scanFailureChecksOwnershipBeforeResettingPeers() {
        val factory = controller.javaClass.getDeclaredMethod("createScanCallback").apply { isAccessible = true }
        val old = factory.invoke(controller) as ScanCallback
        val replacement = factory.invoke(controller) as ScanCallback
        field("scanCallback").set(controller, old)
        field("isScanning").setBoolean(controller, true)

        whileBlockedBy(callback, { old.onScanFailed(ScanCallback.SCAN_FAILED_INTERNAL_ERROR) }) {
            assertTrue(field("isScanning").getBoolean(controller))
            field("scanCallback").set(controller, replacement)
            field("activeGatt").set(controller, gatt)
        }

        assertTrue(field("isScanning").getBoolean(controller))
        assertSame(gatt, field("activeGatt").get(controller))
        assertTrue(!shadow.isClosed)
    }

    @Test
    fun advertiseFailureCannotClearAReplacement() {
        val old = field("advertiseCallback").get(controller) as android.bluetooth.le.AdvertiseCallback
        val replacement = object : android.bluetooth.le.AdvertiseCallback() {}
        field("isAdvertising").setBoolean(controller, true)

        whileBlockedBy(controller, { old.onStartFailure(android.bluetooth.le.AdvertiseCallback.ADVERTISE_FAILED_INTERNAL_ERROR) }) {
            field("advertiseCallback").set(controller, replacement)
        }
        assertTrue(field("isAdvertising").getBoolean(controller))
    }

    // BLOCKED alone can also mean contention inside Robolectric or another controller lock.
    // java.lang.management is not in android.jar, so it is called by reflection.
    private fun awaitBlockedBy(thread: Thread, monitor: Any) {
        fun type(name: String) = Class.forName("java.lang.management.$name")
        val threads = type("ManagementFactory").getMethod("getThreadMXBean").invoke(null)
        val threadInfo = type("ThreadMXBean").getMethod("getThreadInfo", Long::class.javaPrimitiveType)
        val ownerId = type("ThreadInfo").getMethod("getLockOwnerId")
        val lockInfo = type("ThreadInfo").getMethod("getLockInfo")
        val lockHash = type("LockInfo").getMethod("getIdentityHashCode")
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (thread.isAlive && System.nanoTime() < deadline) {
            val info = threadInfo.invoke(threads, thread.id) ?: break
            val lock = lockInfo.invoke(info)
            if (thread.state == Thread.State.BLOCKED && ownerId.invoke(info) == Thread.currentThread().id &&
                lock != null && lockHash.invoke(lock) == System.identityHashCode(monitor)
            ) return
            thread.join(10)
        }
        throw AssertionError("Expected ${thread.name} to block on $monitor, got ${threadInfo.invoke(threads, thread.id)}")
    }

    private fun whileBlockedBy(monitor: Any, operation: () -> Unit, check: () -> Unit) {
        val task = FutureTask<Unit> { operation() }
        val thread = Thread(task).apply { isDaemon = true }
        synchronized(monitor) {
            thread.start()
            awaitBlockedBy(thread, monitor)
            check()
        }
        task.get(5, TimeUnit.SECONDS)
    }

    @Test
    fun resetCanRetireQueuedPeerBeforeConcurrentPumpClaimsIt() {
        val queued = BluetoothAdapter.getDefaultAdapter().getRemoteDevice("02:00:00:00:00:02")
        field("activeGatt").set(controller, gatt)
        controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java
        ).apply { isAccessible = true }.invoke(controller, queued)
        field("activeGatt").set(controller, null)
        val pump = controller.javaClass.getDeclaredMethod("pumpConnectQueue").apply { isAccessible = true }
        val reset = controller.javaClass.getDeclaredMethod("resetPeerDiscoveryState", String::class.java)
            .apply { isAccessible = true }
        val queue = field("connectQueue").get(controller) as Collection<*>
        assertTrue(queue.size == 1)
        whileBlockedBy(callback, { pump.invoke(controller) }) {
            assertTrue(queue.size == 1)
            reset.invoke(controller, "scan_stop")
        }
        assertTrue(queue.isEmpty())
        assertNull(field("activeGatt").get(controller))
    }

    @Test
    fun coolingPeerDoesNotDelayReadyPeer() {
        checkConnectionOrder(secondWaitMs = 0)
    }

    @Test
    fun allCoolingPeersResumeAtFirstExpiry() {
        checkConnectionOrder(secondWaitMs = 2_000)
    }

    @Suppress("UNCHECKED_CAST")
    private fun checkConnectionOrder(secondWaitMs: Long) {
        val adapter = BluetoothAdapter.getDefaultAdapter()
        val first = adapter.getRemoteDevice("02:00:00:00:00:02")
        val second = adapter.getRemoteDevice("02:00:00:00:00:03")
        val enqueue = controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java
        ).apply { isAccessible = true }
        field("activeGatt").set(controller, gatt)
        enqueue.invoke(controller, first)
        enqueue.invoke(controller, second)
        val attempts = field("lastConnectAttemptAtMs").get(controller) as MutableMap<String, Long>
        val now = System.currentTimeMillis()
        attempts[first.address] = now
        if (secondWaitMs > 0) attempts[second.address] = now - 10_000 + secondWaitMs
        field("activeGatt").set(controller, null)
        controller.javaClass.getDeclaredMethod("pumpConnectQueue").apply { isAccessible = true }.invoke(controller)
        if (secondWaitMs > 0) {
            assertNull(field("activeGatt").get(controller))
            attempts.remove(second.address)
            org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
                .idleFor(secondWaitMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        }
        assertTrue((field("activeGatt").get(controller) as? BluetoothGatt)?.device == second)
        assertTrue((field("connectQueue").get(controller) as Collection<*>).size == 1)
    }

    @Test
    fun rejectedDiscoveryReleasesSlotWithoutDisconnectCallback() {
        // Robolectric refuses discovery when there are no discoverable services.
        connected()
        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
    }

    @Test
    fun acceptedDiscoveryKeepsOriginalExchangeDeadline() {
        shadow.addDiscoverableService(service)
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        val watchdog = Runnable {}
        field("connectWatchdog").set(controller, watchdog)
        connected()
        assertSame(watchdog, field("connectWatchdog").get(controller))
        assertSame(gatt, field("activeGatt").get(controller))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun refusedRpidBacksOffWithoutRememberingPeer() {
        shadow.addDiscoverableService(service)
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        val unsupported = ByteArray(17).apply { this[0] = 2 }
        val before = System.currentTimeMillis()
        callback.onCharacteristicRead(gatt, characteristic("rpidCharUuid").apply { setValue(unsupported) }, BluetoothGatt.GATT_SUCCESS)

        assertTrue((field("knownPeers").get(controller) as Map<*, *>).isEmpty())
        val until = field("resolutionBackoffUntilMs").get(controller) as Map<String, Long>
        assertTrue(until.getValue(device.address) in (before + 300_000)..(System.currentTimeMillis() + 300_000))

        val deadline = until.getValue(device.address)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        assertTrue(until.getValue(device.address) == deadline)
    }

    @Test
    fun successfulDisconnectWithPendingReadUsesRecoverableBackoff() {
        controller.javaClass.getDeclaredMethod("enqueueConnect", android.bluetooth.BluetoothDevice::class.java)
            .apply { isAccessible = true }.invoke(controller, device)
        val active = field("activeGatt").get(controller) as BluetoothGatt
        val before = System.currentTimeMillis()
        callback.onConnectionStateChange(active, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertNull(field("activeGatt").get(controller))
        val until = field("resolutionBackoffUntilMs").get(controller) as Map<*, *>
        assertTrue((until[device.address] as? Long ?: 0L) in (before + 30_000)..(System.currentTimeMillis() + 30_000))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun failedDisconnectAfterResolutionKeepsPeerWithoutBackoff() {
        shadow.addDiscoverableService(service)
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        val rpid = characteristic("rpidCharUuid").apply { setValue(ByteArray(17) { 1 }) }
        callback.onCharacteristicRead(gatt, rpid, BluetoothGatt.GATT_SUCCESS)
        assertTrue(reads.isEmpty())
        assertSame(gatt, field("activeGatt").get(controller))

        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        assertNull(field("activeGatt").get(controller))
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    fun disconnectWithoutPendingReadDoesNotBackOff() {
        field("activeGatt").set(controller, gatt)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertTrue((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>).isEmpty())
    }

    @Test
    fun reconfiguringTimingRetiresInFlightRead() {
        shadow.addDiscoverableService(service)
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
        armWatchdog()
        controller.onMethodCall(
            MethodCall("configure", mapOf("eninSeconds" to 300)), BarnardPluginTest.RecordingResult()
        )
        assertSame(gatt, field("activeGatt").get(controller))

        controller.onMethodCall(
            MethodCall("configure", mapOf("eninSeconds" to 600)), BarnardPluginTest.RecordingResult()
        )
        assertTrue(shadow.isClosed)
        assertNull(field("activeGatt").get(controller))
        assertNull(field("connectWatchdog").get(controller))
        callback.onServicesDiscovered(gatt, BluetoothGatt.GATT_SUCCESS)
        assertTrue((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>).isEmpty())
    }

    private fun armWatchdog() {
        val arm = controller.javaClass.declaredMethods.single { it.name == "armConnectWatchdog" }
        arm.isAccessible = true
        val start = android.os.SystemClock.uptimeMillis()
        if (arm.parameterCount == 2) {
            arm.invoke(controller, device.address, start)
        } else {
            arm.invoke(controller, gatt, device.address, start)
        }
    }

    @Test
    fun lateArmCannotReplaceNextConnectionDeadline() {
        val nextDevice = BluetoothAdapter.getDefaultAdapter().getRemoteDevice("02:00:00:00:00:02")
        val next = ShadowBluetoothGatt.newInstance(nextDevice)
        val deadline = Runnable {}
        field("activeGatt").set(controller, next)
        field("connectWatchdog").set(controller, deadline)

        armWatchdog()

        assertSame(deadline, field("connectWatchdog").get(controller))
    }

    private fun startWhileAdvertising(firstStart: Boolean = false): ShadowBluetoothGattServer {
        val adapter = Shadow.extract<ShadowBluetoothAdapter>(BluetoothAdapter.getDefaultAdapter())
        adapter.setEnabled(true)
        adapter.setIsMultipleAdvertisementSupported(true)
        field("isAdvertising").setBoolean(controller, true)
        val method = if (firstStart) "buildAndAddGattServer" else "startAdvertise"
        controller.javaClass.getDeclaredMethod(method).apply { isAccessible = true }.invoke(controller)
        val registration = field("serviceRegistration").get(controller)
        val pending = registration.javaClass.getDeclaredField("pending").apply { isAccessible = true }
        return Shadow.extract(pending.get(registration) as BluetoothGattServer)
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun failedServiceRegistrationCanRetryWhileAdvertising() {
        val first = startWhileAdvertising(firstStart = true)
        val registration = field("serviceRegistration").get(controller) as BarnardV2Policy.ServiceRegistration<*>
        assertNull(registration.registered)
        first.gattServerCallback.onServiceAdded(BluetoothGatt.GATT_FAILURE, service)
        assertTrue(!registration.hasServer())
        val retry = startWhileAdvertising()
        assertSame(retry, startWhileAdvertising())
        first.gattServerCallback.onServiceAdded(BluetoothGatt.GATT_SUCCESS, service)
        assertNull(registration.registered)
        retry.gattServerCallback.onServiceAdded(BluetoothGatt.GATT_SUCCESS, service)
        assertSame(retry, Shadow.extract<ShadowBluetoothGattServer>(registration.registered as BluetoothGattServer))
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun pendingServerAnswersReadButFailedServerCannot() {
        val server = startWhileAdvertising(firstStart = true)
        val hash = characteristic("eventCodeHashCharUuid")
        server.gattServerCallback.onCharacteristicReadRequest(device, 1, 0, hash)
        assertTrue(server.responses.single().isEmpty())

        server.gattServerCallback.onServiceAdded(BluetoothGatt.GATT_FAILURE, service)
        server.gattServerCallback.onCharacteristicReadRequest(device, 2, 0, hash)
        assertTrue(server.responses.size == 1)
    }

    @Test
    fun disconnectDuringDisplayIdReadKeepsDetection() {
        checkDisplayIdDisconnect(BluetoothGatt.GATT_SUCCESS)
    }

    @Test
    fun failedConnectionDuringDisplayIdReadKeepsDetection() {
        checkDisplayIdDisconnect(BluetoothGatt.GATT_FAILURE)
    }

    @Suppress("UNCHECKED_CAST")
    private fun checkDisplayIdDisconnect(status: Int) {
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        val pending = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        values.getDeclaredField("rpid").apply { isAccessible = true }.set(pending, ByteArray(17).apply { this[0] = 1 })
        values.getDeclaredField("waitingForDisplayId").apply { isAccessible = true }.setBoolean(pending, true)
        reads[device.address] = pending
        field("activeGatt").set(controller, gatt)
        callback.onConnectionStateChange(gatt, status, BluetoothProfile.STATE_DISCONNECTED)
        val late = characteristic("displayIdCharUuid").apply { setValue(ByteArray(4)) }
        callback.onCharacteristicRead(gatt, late, BluetoothGatt.GATT_SUCCESS)

        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
        assertTrue(reads.isEmpty())
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun displayIdTimeoutKeepsDetectionAndFreesSlotAtOriginalDeadline() {
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        val pending = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        values.getDeclaredField("rpid").apply { isAccessible = true }.set(pending, ByteArray(17).apply { this[0] = 1 })
        values.getDeclaredField("waitingForDisplayId").apply { isAccessible = true }.setBoolean(pending, true)
        reads[device.address] = pending
        field("activeGatt").set(controller, gatt)
        armWatchdog()

        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        main.idleFor(7_999, java.util.concurrent.TimeUnit.MILLISECONDS)
        assertSame(gatt, field("activeGatt").get(controller))
        main.idleFor(1, java.util.concurrent.TimeUnit.MILLISECONDS)

        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
        assertTrue(reads.isEmpty())
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun resetCancelsBoundaryRetryEvenWhenScanRestarts() {
        val pending = field("pendingBoundaryRetryDevices").get(controller) as MutableMap<String, android.bluetooth.BluetoothDevice>
        pending[device.address] = device
        controller.javaClass.getDeclaredMethod("schedulePendingBoundaryRetry", String::class.java)
            .apply { isAccessible = true }.invoke(controller, device.address)
        controller.javaClass.getDeclaredMethod("resetPeerDiscoveryState", String::class.java)
            .apply { isAccessible = true }.invoke(controller, "scan_stop")
        field("isScanning").setBoolean(controller, true)
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
            .idleFor(1, java.util.concurrent.TimeUnit.SECONDS)
        assertTrue((field("lastConnectAttemptAtMs").get(controller) as Map<*, *>).isEmpty())
        assertNull(field("activeGatt").get(controller))
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun failedAdvertiseStartReleasesPendingServer() {
        startWhileAdvertising(firstStart = true)
        val callback = field("advertiseCallback").get(controller) as android.bluetooth.le.AdvertiseCallback
        callback.onStartFailure(android.bluetooth.le.AdvertiseCallback.ADVERTISE_FAILED_INTERNAL_ERROR)
        val registration = field("serviceRegistration").get(controller) as BarnardV2Policy.ServiceRegistration<*>
        assertTrue(!registration.hasServer())
        assertTrue(!field("isAdvertising").getBoolean(controller))
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun oldServerCannotPublishNewEventHashWhileJoinIsInProgress() {
        val old = startWhileAdvertising(firstStart = true)
        val prefs = field("prefs").get(controller) as android.content.SharedPreferences
        var observed = false
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "eventCode") {
                observed = true
                old.gattServerCallback.onCharacteristicReadRequest(device, 1, 0, characteristic("eventCodeHashCharUuid"))
            }
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        try {
            controller.javaClass.getDeclaredMethod("joinEvent", String::class.java)
                .apply { isAccessible = true }.invoke(controller, "fake-new-event")
            org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            assertTrue(observed)
            assertTrue(old.responses.isEmpty())
        } finally {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
}

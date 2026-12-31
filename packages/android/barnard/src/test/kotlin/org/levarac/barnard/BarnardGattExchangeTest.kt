// Use of this source code is governed by a BSD-style license.

package org.levarac.barnard

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.levarac.barnard.BarnardCrypto.toHex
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

    // Without a Bluetooth stack the framework reports that the response was not sent.
    @Implementation
    override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?): Boolean {
        super.sendResponse(device, requestId, status, offset, value)
        return true
    }
}

@Implements(BluetoothLeAdvertiser::class)
internal class FailingAdvertiser {
    val started = CountDownLatch(1)
    val fail = CountDownLatch(1)
    lateinit var duringStop: () -> Unit

    @Implementation
    fun startAdvertising(settings: AdvertiseSettings, data: AdvertiseData, callback: AdvertiseCallback) {
        started.countDown()
        assertTrue(fail.await(10, TimeUnit.SECONDS))
        throw IllegalStateException("test start failure")
    }

    @Implementation
    fun stopAdvertising(callback: AdvertiseCallback) = duringStop()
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
    private val controller = BarnardEngine(context)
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

    @Test
    @Suppress("UNCHECKED_CAST")
    fun detectionAndRssiUseTheEninThatGeneratedEachReporterRpid() {
        val compute = controller.javaClass.getDeclaredMethod("computePayload", Long::class.javaPrimitiveType)
            .apply { isAccessible = true }
        val expected = (compute.invoke(controller, 1_500_000L) as ByteArray).toHex()
        val reports = mutableListOf<Pair<Long, String>>()
        controller.onEvent = {
            when (it) {
                is BarnardEvent.Detection -> reports.add(it.detection.enin to it.detection.reporterRpid)
                is BarnardEvent.RssiUpdate -> reports.add(it.update.enin to it.update.reporterRpid)
                else -> Unit
            }
        }
        rejectRead("displayIdCharUuid")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        // A configuration change between payload generation and a second lookup would give a different ENIN.
        var lookups = 0
        controller.eninAt = { if (lookups++ == 0) 5u else 6u }
        val rpid = characteristic("rpidCharUuid").apply { setValue(ByteArray(17) { 1 }) }
        callback.onCharacteristicRead(gatt, rpid, BluetoothGatt.GATT_SUCCESS)
        assertEquals(1, lookups)
        lookups = 0
        controller.javaClass.getDeclaredMethod(
            "emitRssiUpdate", String::class.java, Int::class.javaPrimitiveType, Long::class.javaPrimitiveType
        ).apply { isAccessible = true }.invoke(controller, device.address, -60, 1_500_000L)
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(1, lookups)
        assertEquals(listOf(5L to expected, 5L to expected), reports)
    }

    @Test
    fun autoStartsANewSessionOnlyWhenScanActuallyStarts() {
        val adapter = Shadow.extract<ShadowBluetoothAdapter>(BluetoothAdapter.getDefaultAdapter())
        adapter.setIsMultipleAdvertisementSupported(false)
        org.robolectric.Shadows.shadowOf(context as android.app.Application)
            .grantPermissions(android.Manifest.permission.ACCESS_FINE_LOCATION)
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        val session = field("eventInfoDiscoverySession")
        val previous = session.get(controller)
        budget.recordSemanticUnavailable(device.address)
        adapter.setEnabled(false)
        assertTrue(!controller.startAuto().scanningStarted)
        assertSame(previous, session.get(controller))
        assertTrue(!budget.canStart(device.address, System.currentTimeMillis()))
        adapter.setEnabled(true)
        assertTrue(controller.startAuto().scanningStarted)
        val active = session.get(controller)
        assertTrue(active !== previous)
        assertTrue(budget.canStart(device.address, System.currentTimeMillis()))
        budget.recordSemanticUnavailable(device.address)
        controller.startScan()
        assertSame(active, session.get(controller))
        assertTrue(!budget.canStart(device.address, System.currentTimeMillis()))
        controller.stopScan()
    }

    @Test
    fun timingChangeRetiresActiveAndQueuedReads() {
        val enqueue = controller.javaClass.getDeclaredMethod(
            "enqueueConnect", BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
        ).apply { isAccessible = true }
        enqueue.invoke(controller, device, false)
        val active = field("activeGatt").get(controller) as BluetoothGatt
        enqueue.invoke(controller, BluetoothAdapter.getDefaultAdapter().getRemoteDevice("02:00:00:00:00:02"), false)
        val queue = field("connectQueue").get(controller) as Collection<*>
        controller.configure(eninSeconds = 300)
        assertSame(active, field("activeGatt").get(controller))
        assertEquals(1, queue.size)

        controller.configure(eninSeconds = 600)
        assertTrue(Shadow.extract<ShadowBluetoothGatt>(active).isClosed)
        assertNull(field("activeGatt").get(controller))
        assertNull(field("connectWatchdog").get(controller))
        assertTrue(queue.isEmpty())
        assertTrue((field("peripheralReadValues").get(controller) as Map<*, *>).isEmpty())
        callback.onServicesDiscovered(active, BluetoothGatt.GATT_SUCCESS)
        assertTrue((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>).isEmpty())
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun connectionFailureChargesEventInfoButExhaustionStillAllowsResolution() {
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        val enqueue = controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
        ).apply { isAccessible = true }
        enqueue.invoke(controller, device, false)
        val first = field("activeGatt").get(controller) as BluetoothGatt
        assertTrue(!budget.canStart(device.address, System.currentTimeMillis()))
        callback.onConnectionStateChange(first, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        val now = System.currentTimeMillis()
        assertTrue(!budget.canStart(device.address, now))
        assertTrue(budget.retryDue(device.address, now + 31_000))
        // Robolectric's handler clock does not advance the wall clock used by these timers.
        fun expireResolutionTimers() {
            (field("lastConnectAttemptAtMs").get(controller) as MutableMap<*, *>).clear()
            (field("resolutionBackoffUntilMs").get(controller) as MutableMap<*, *>).clear()
        }
        expireResolutionTimers()
        val retries = budget.javaClass.getDeclaredField("retryAfterMs").apply { isAccessible = true }
        (retries.get(budget) as MutableMap<String, Long>)[device.address] = now - 1
        enqueue.invoke(controller, device, false)
        val second = field("activeGatt").get(controller) as BluetoothGatt
        callback.onConnectionStateChange(second, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        expireResolutionTimers()
        assertTrue(!budget.canStart(device.address, now + 62_000))
        enqueue.invoke(controller, device, true)
        assertNull(field("activeGatt").get(controller))
        enqueue.invoke(controller, device, false)
        val resolution = field("activeGatt").get(controller) as BluetoothGatt
        val pending = (field("peripheralReadValues").get(controller) as Map<*, *>)[device.address]!!
        assertTrue(!pending.javaClass.getDeclaredField("eventInfoAttempt").apply { isAccessible = true }.getBoolean(pending))
        callback.onConnectionStateChange(resolution, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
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
    fun stopWaitsForGattBeforeDisarmingWatchdog() {
        val watchdog = Runnable {}
        field("connectWatchdog").set(controller, watchdog)
        field("isScanning").setBoolean(controller, true)

        whileBlockedBy(callback, { controller.stopScan() }) {
            assertSame(watchdog, field("connectWatchdog").get(controller))
        }
        assertNull(field("connectWatchdog").get(controller))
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

    @Test
    fun permissionResultCannotTakeCallbackAlreadyClaimedByDispose() {
        val received = mutableListOf<BarnardPermissionResult>()
        val pending: (BarnardPermissionResult) -> Unit = {
            assertTrue(!Thread.holdsLock(controller))
            received.add(it)
        }
        field("pendingPermissionCallback").set(controller, pending)
        whileBlockedBy(controller, {
            assertTrue(!controller.onRequestPermissionsResult(0xB4D, emptyArray(), intArrayOf()))
        }) {
            assertSame(pending, field("pendingPermissionCallback").get(controller))
            field("pendingPermissionCallback").set(controller, null)
        }
        assertTrue(received.isEmpty())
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
    @Config(shadows = [PendingGattServer::class])
    fun relayProviderCanReadHostStateWhileGattReadWaitsForEnin() {
        val server = startWhileAdvertising(firstStart = true)
        val rpid = characteristic("rpidCharUuid")
        val lock = field("eventInfoStateLock").get(controller)
        val read = FutureTask<Unit> {
            server.gattServerCallback.onCharacteristicReadRequest(device, 1, 0, rpid)
        }
        controller.configureParticipantRelay(
            verifier = BarnardRelayVerifier { _, _ -> BarnardRelayVerification.Rejected },
            joinedEventProvider = BarnardRelayJoinedEventProvider {
                assertTrue(Thread.holdsLock(lock))
                val reader = Thread(read, "GATT read").apply { isDaemon = true }
                reader.start()
                awaitBlockedBy(reader, lock)
                val state = controller.getState()
                val capabilities = controller.getCapabilities()
                assertTrue(state.isAdvertising)
                assertEquals(state.eninSeconds, capabilities.eninSeconds)
                assertEquals(32, controller.getCurrentRpi().length)
                null
            },
        )
        // Create the relay without a radio observation. Bound the whole callback, including re-entry.
        synchronized(lock) {
            controller.javaClass.getDeclaredMethod("ensureParticipantRelayLocked")
                .apply { isAccessible = true }.invoke(controller)
        }
        val timer = FutureTask<Unit> { controller.relayTimerDidFire() }
        Thread(timer, "relay timer").apply { isDaemon = true }.start()
        timer.get(10, TimeUnit.SECONDS)
        read.get(5, TimeUnit.SECONDS)
        assertEquals(17, server.responses.single().size)
    }

    @Test
    fun resetWaitsForInFlightGattCallbackBeforeClosingTheConnection() {
        field("activeGatt").set(controller, gatt)
        val reset = controller.javaClass.getDeclaredMethod("resetPeerDiscoveryState", String::class.java)
            .apply { isAccessible = true }
        whileBlockedBy(callback, { reset.invoke(controller, "scan_stop") }) {
            assertSame(gatt, field("activeGatt").get(controller))
            assertTrue(!shadow.isClosed)
        }
        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
    }

    @Test
    fun joinAndLeaveWaitForTheServerReadBeforePublishingANewEvent() {
        controller.joinEvent("old-event")
        val oldTek = controller.exportCurrentTek()
        whileBlockedBy(controller, { controller.joinEvent("new-event") }) {
            assertEquals("old-event", controller.getCurrentEventCode())
            assertTrue(oldTek == controller.exportCurrentTek())
        }
        val newTek = controller.exportCurrentTek()
        assertTrue(newTek != oldTek)
        whileBlockedBy(controller, { controller.leaveEvent() }) {
            assertEquals("new-event", controller.getCurrentEventCode())
            assertTrue(newTek == controller.exportCurrentTek())
        }
        assertNull(controller.getCurrentEventCode())
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun queuedReadCannotOutliveTheServerDuringAnEventSwitch() {
        val old = startWhileAdvertising(firstStart = true)
        val hash = characteristic("eventCodeHashCharUuid")
        whileBlockedBy(controller, {
            old.gattServerCallback.onCharacteristicReadRequest(device, 1, 0, hash)
        }) {
            controller.joinEvent("new-event")
        }
        assertTrue(old.responses.isEmpty())
    }

    @Test
    fun eventInfoNameOnlyAppliesToItsEvent() {
        controller.joinEvent("fake-a")
        controller.configureEventInfoServing(true, true, "Hall A")
        controller.joinEvent("fake-a")
        assertTrue(controller.eventInfoValueForRead() != null)
        controller.joinEvent("fake-b")
        assertNull(controller.eventInfoValueForRead())
        controller.configureEventInfoServing(true, true, "Hall B")
        assertTrue(controller.eventInfoValueForRead() != null)
        controller.configure(eventCode = "fake-c")
        assertNull(controller.eventInfoValueForRead())
        controller.configureEventInfoServing(true, true, "Hall C")
        controller.leaveEvent()
        controller.joinEvent("fake-d")
        assertNull(controller.eventInfoValueForRead())
    }

    @Suppress("UNCHECKED_CAST")
    private fun beginServices(count: Int, vararg names: String): List<BluetoothGattCharacteristic> {
        controller.joinEvent("hall")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        assertTrue(budget.beginAttempt(device.address, System.currentTimeMillis()))
        repeat(count) {
            val svc = BluetoothGattService(service.uuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            for (name in names) svc.addCharacteristic(characteristic(name))
            shadow.addDiscoverableService(svc)
        }
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        connected()
        callback.onServicesDiscovered(gatt, BluetoothGatt.GATT_SUCCESS)
        return (shadow as PendingGattRead).requested
    }

    private fun respond(ch: BluetoothGattCharacteristic, value: ByteArray, status: Int = BluetoothGatt.GATT_SUCCESS) {
        ch.setValue(value)
        callback.onCharacteristicRead(gatt, ch, status)
    }

    private fun resolveFirstService(): BluetoothGattCharacteristic {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid")
        respond(reads.last(), BarnardCrypto.computeEventCodeHash("hall"))
        respond(reads.last(), ByteArray(17) { 1 })
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertEquals(3, reads.size)
        return reads.last()
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun matchThenMismatchKeepsResolution() {
        respond(resolveFirstService(), byteArrayOf(1))
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun matchThenDisconnectKeepsResolution() {
        resolveFirstService()
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    private fun crossBoundaryAfterMismatch(version: Byte): Long {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid", "displayIdCharUuid")
        val until = field("resolutionBackoffUntilMs").get(controller) as Map<*, *>
        val before = System.currentTimeMillis()
        respond(reads.last(), byteArrayOf(1))
        val deadline = until[device.address] as Long
        assertTrue(deadline >= before + 300_000)
        respond(reads.last(), BarnardCrypto.computeEventCodeHash("hall"))
        respond(reads.last(), ByteArray(17) { version })
        val attempts = field("peripheralReadValues").get(controller) as Map<*, *>
        val pending = checkNotNull(attempts[device.address])
        pending.javaClass.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(pending, 1_799_000L)
        pending.javaClass.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(pending, 1_800_000L)
        respond(reads.last(), ByteArray(4))

        field("isScanning").setBoolean(controller, true)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertNull(field("activeGatt").get(controller))
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
            .idleFor(BarnardCrypto.rpidBoundaryRetryDelayMs, TimeUnit.MILLISECONDS)
        return deadline
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    @Suppress("UNCHECKED_CAST")
    fun boundaryRetryBypassesEachRefusalBackoffOnlyOnce() {
        controller.joinEvent("hall")
        field("isScanning").setBoolean(controller, true)
        val enqueue = controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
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
            reply(BarnardCrypto.computeEventCodeHash("hall"))
            reply(ByteArray(17) { 1 })
            val attempts = field("peripheralReadValues").get(controller) as Map<*, *>
            val read = checkNotNull(attempts[device.address])
            read.javaClass.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(read, 1_799_000L)
            read.javaClass.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(read, 1_800_000L)
            callback.onConnectionStateChange(connection, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
            assertNull(active.get(controller))
            main.idleFor(BarnardCrypto.rpidBoundaryRetryDelayMs, TimeUnit.MILLISECONDS)
        }

        enqueue.invoke(controller, device, false)
        disconnectAcrossBoundary(refuseFirst = true)
        val deadline = checkNotNull(backoff[device.address])
        assertEquals(device, (active.get(controller) as BluetoothGatt).device)
        assertTrue((field("boundaryRetryOverrides").get(controller) as Set<*>).isEmpty())

        disconnectAcrossBoundary(refuseFirst = false)
        assertNull(active.get(controller))
        assertEquals(deadline, backoff[device.address])

        backoff[device.address] = System.currentTimeMillis() - 1
        enqueue.invoke(controller, device, false)
        assertNull(backoff[device.address])
        disconnectAcrossBoundary(refuseFirst = true)
        assertTrue(checkNotNull(backoff[device.address]) > System.currentTimeMillis())
        assertEquals(device, (active.get(controller) as BluetoothGatt).device)
        assertTrue((field("boundaryRetryOverrides").get(controller) as Set<*>).isEmpty())
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun mismatchThenBoundaryCrossingAllowsOneRetryAndKeepsBackoffOnDisconnect() {
        val deadline = crossBoundaryAfterMismatch(1)
        val retry = field("activeGatt").get(controller) as BluetoothGatt?
        assertEquals(device, retry?.device)
        callback.onConnectionStateChange(checkNotNull(retry), BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertEquals(deadline, (field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun mismatchThenUnsupportedRpidAcrossBoundaryKeepsBackoff() {
        val deadline = crossBoundaryAfterMismatch(2)
        assertNull(field("activeGatt").get(controller))
        assertEquals(deadline, (field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun singleServiceMismatchKeepsRejectedBackoff() {
        val reads = beginServices(1, "eventCodeHashCharUuid")
        val before = System.currentTimeMillis()
        respond(reads.single(), byteArrayOf(1))
        val deadline = (field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address] as Long
        assertTrue(deadline in (before + 300_000)..(System.currentTimeMillis() + 300_000))
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun failedReadThenUnreadableEventInfoRetriesOnce() {
        val reads = beginServices(2, "eventCodeHashCharUuid", "eventInfoCharUuid")
        field("isScanning").setBoolean(controller, true)
        respond(reads.last(), byteArrayOf(1))
        respond(reads.last(), byteArrayOf(), BluetoothGatt.GATT_FAILURE)
        respond(reads.last(), byteArrayOf(1))
        respond(reads.last(), byteArrayOf(), BluetoothGatt.GATT_READ_NOT_PERMITTED)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        checkEventInfoRetryAfterDisplayId()
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun twoMissingEventInfoValuesAreFinal() {
        val reads = beginServices(2, "eventCodeHashCharUuid")
        respond(reads.last(), byteArrayOf(1))
        respond(reads.last(), byteArrayOf(1))
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        assertTrue(!budget.canStart(device.address, System.currentTimeMillis() + 31_000))
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun missingB004SchedulesOneRetryAcrossServices() {
        val reads = beginServices(2)
        assertTrue(reads.isEmpty())
        field("isScanning").setBoolean(controller, true)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        checkEventInfoRetryAfterDisplayId()
    }

    @Test
    fun eventInfoOutcomeAcrossServices() {
        val success = BarnardEngine.EventInfoOutcome.SUCCESS
        val retryable = BarnardEngine.EventInfoOutcome.RETRYABLE
        val unavailable = BarnardEngine.EventInfoOutcome.UNAVAILABLE
        for (result in listOf(success, retryable, unavailable)) {
            assertEquals(result, result.combinedWith(null))
            assertEquals(success, result.combinedWith(success))
            assertEquals(success, success.combinedWith(result))
        }
        assertEquals(retryable, unavailable.combinedWith(retryable))
        assertEquals(retryable, retryable.combinedWith(unavailable))
        assertEquals(unavailable, unavailable.combinedWith(unavailable))
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun connectionReadsAtMostFourServices() {
        val reads = beginServices(6, "eventCodeHashCharUuid")
        repeat(4) { respond(reads.last(), byteArrayOf(1)) }
        assertEquals(4, reads.size)
        assertTrue((field("peripheralReadValues").get(controller) as Map<*, *>).isEmpty())
    }

    @Test
    @Config(shadows = [PendingGattRead::class])
    fun secondServiceHasItsOwnDeadline() {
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
    fun boundaryCrossingStopsBeforeNextServiceAndReleasesAttempt() {
        val reads = beginServices(2, "eventCodeHashCharUuid", "rpidCharUuid", "displayIdCharUuid")
        respond(reads.last(), BarnardCrypto.computeEventCodeHash("hall"))
        respond(reads.last(), ByteArray(17) { 1 })
        val attempts = field("peripheralReadValues").get(controller) as Map<*, *>
        val pending = checkNotNull(attempts[device.address])
        pending.javaClass.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(pending, 1_799_000L)
        pending.javaClass.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(pending, 1_800_000L)
        respond(reads.last(), ByteArray(4))
        assertEquals(3, reads.size)
        assertTrue(attempts.isEmpty())
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        assertTrue(budget.canStart(device.address, System.currentTimeMillis()))

        field("isScanning").setBoolean(controller, true)
        callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_FAILURE, BluetoothProfile.STATE_DISCONNECTED)
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
            .idleFor(BarnardCrypto.rpidBoundaryRetryDelayMs, TimeUnit.MILLISECONDS)
        assertEquals(device, (field("activeGatt").get(controller) as BluetoothGatt).device)
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    @Config(shadows = [PendingGattRead::class])
    fun failedEventInfoDoesNotHideSecondService() {
        val second = BluetoothGattService(service.uuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        val hash = BarnardCrypto.computeEventCodeHash("hall")
        val payload = BarnardEventInfoCodec.serialize("hall", "Hall", hash)
        for (svc in listOf(service, second)) {
            for (name in listOf("eventCodeHashCharUuid", "eventInfoCharUuid")) {
                svc.addCharacteristic(BluetoothGattCharacteristic(characteristic(name).uuid,
                    BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ))
            }
            shadow.addDiscoverableService(svc)
        }
        val requested = (shadow as PendingGattRead).requested
        shadow.setGattCallback(object : BluetoothGattCallback() {})
        var hints = 0
        controller.onEvent = { if (it is BarnardEvent.EventInfoHint) hints++ }
        connected()
        callback.onServicesDiscovered(gatt, BluetoothGatt.GATT_SUCCESS)
        assertEquals(2, gatt.services.size)
        for ((index, svc) in gatt.services.withIndex()) {
            val code = svc.getCharacteristic(characteristic("eventCodeHashCharUuid").uuid)
            val info = svc.getCharacteristic(characteristic("eventInfoCharUuid").uuid)
            assertSame(code, requested.last())
            code.setValue(if (index == 0) byteArrayOf(1) else hash)
            callback.onCharacteristicRead(gatt, code, BluetoothGatt.GATT_SUCCESS)
            assertSame(info, requested.last())
            info.setValue(payload)
            callback.onCharacteristicRead(gatt, info,
                if (index == 0) BluetoothGatt.GATT_FAILURE else BluetoothGatt.GATT_SUCCESS)
        }
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(1, hints)
        assertTrue(reads.isEmpty())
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
    fun successfulDisconnectWithPendingReadUsesRecoverableBackoff() {
        controller.javaClass.getDeclaredMethod("enqueueConnect", android.bluetooth.BluetoothDevice::class.java, Boolean::class.javaPrimitiveType)
            .apply { isAccessible = true }.invoke(controller, device, false)
        val active = field("activeGatt").get(controller) as BluetoothGatt
        val before = System.currentTimeMillis()
        callback.onConnectionStateChange(active, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        assertNull(field("activeGatt").get(controller))
        val until = field("resolutionBackoffUntilMs").get(controller) as Map<*, *>
        assertTrue((until[device.address] as? Long ?: 0L) in (before + 30_000)..(System.currentTimeMillis() + 30_000))
    }

    @Test
    fun disconnectDuringEventInfoReadBacksOffOnlyEventInfo() {
        for (status in listOf(BluetoothGatt.GATT_SUCCESS, BluetoothGatt.GATT_FAILURE)) {
            val peer = BluetoothAdapter.getDefaultAdapter().getRemoteDevice(
                if (status == BluetoothGatt.GATT_SUCCESS) "02:00:00:00:00:02" else "02:00:00:00:00:03"
            )
            controller.javaClass.getDeclaredMethod(
                "enqueueConnect", BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
            ).apply { isAccessible = true }.invoke(controller, peer, false)
            val active = field("activeGatt").get(controller) as BluetoothGatt
            val pending = (field("peripheralReadValues").get(controller) as Map<*, *>)[peer.address]!!
            pending.javaClass.getDeclaredField("waitingForEventInfo").apply { isAccessible = true }.setBoolean(pending, true)
            callback.onConnectionStateChange(active, status, BluetoothProfile.STATE_DISCONNECTED)
            assertNull(field("activeGatt").get(controller))
            assertTrue((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>).isEmpty())
            val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
            assertTrue(budget.retryDue(peer.address, System.currentTimeMillis() + 31_000))
        }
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
    fun resetCanRetireQueuedPeerBeforeConcurrentPumpClaimsIt() {
        val queued = BluetoothAdapter.getDefaultAdapter().getRemoteDevice("02:00:00:00:00:02")
        field("activeGatt").set(controller, gatt)
        controller.javaClass.getDeclaredMethod(
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
        ).apply { isAccessible = true }.invoke(controller, queued, false)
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
            "enqueueConnect", android.bluetooth.BluetoothDevice::class.java, Boolean::class.javaPrimitiveType
        ).apply { isAccessible = true }
        field("activeGatt").set(controller, gatt)
        enqueue.invoke(controller, first, false)
        enqueue.invoke(controller, second, false)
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
        val method = if (firstStart) "buildAndAddGattServer" else "startAdvertiseInternal"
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
        field("isScanning").setBoolean(controller, true)
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        val pending = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        values.getDeclaredField("rpid").apply { isAccessible = true }.set(pending, ByteArray(17).apply { this[0] = 1 })
        values.getDeclaredField("waitingForDisplayId").apply { isAccessible = true }.setBoolean(pending, true)
        reads[device.address] = pending
        field("activeGatt").set(controller, gatt)
        val detections = mutableListOf<BarnardDetectionEvent>()
        controller.onEvent = { if (it is BarnardEvent.Detection) detections.add(it.detection) }
        callback.onConnectionStateChange(gatt, status, BluetoothProfile.STATE_DISCONNECTED)
        val late = characteristic("displayIdCharUuid").apply { setValue(ByteArray(4)) }
        callback.onCharacteristicRead(gatt, late, BluetoothGatt.GATT_SUCCESS)
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
        assertTrue(reads.isEmpty())
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull(detections.single().detectedDisplayId)
        assertNull((field("resolutionBackoffUntilMs").get(controller) as Map<*, *>)[device.address])
        checkEventInfoRetryAfterDisplayId()
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun displayIdTimeoutKeepsDetectionAndFreesSlotAtOriginalDeadline() {
        field("isScanning").setBoolean(controller, true)
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        val pending = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        values.getDeclaredField("rpid").apply { isAccessible = true }.set(pending, ByteArray(17).apply { this[0] = 1 })
        values.getDeclaredField("waitingForDisplayId").apply { isAccessible = true }.setBoolean(pending, true)
        reads[device.address] = pending
        field("activeGatt").set(controller, gatt)
        val detections = mutableListOf<BarnardDetectionEvent>()
        controller.onEvent = { if (it is BarnardEvent.Detection) detections.add(it.detection) }
        armWatchdog()

        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        main.idleFor(7_999, java.util.concurrent.TimeUnit.MILLISECONDS)
        assertSame(gatt, field("activeGatt").get(controller))
        main.idleFor(1, java.util.concurrent.TimeUnit.MILLISECONDS)

        assertNull(field("activeGatt").get(controller))
        assertTrue(shadow.isClosed)
        assertTrue(reads.isEmpty())
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).containsKey(device.address))
        assertNull(detections.single().detectedDisplayId)
        checkEventInfoRetryAfterDisplayId()
    }

    private fun checkEventInfoRetryAfterDisplayId() {
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        main.idleFor(29, TimeUnit.SECONDS)
        assertNull(field("activeGatt").get(controller))
        // Advance the wall-clock budget separately from the Handler clock.
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        assertTrue(budget.retryDue(device.address, System.currentTimeMillis() + 30_000))
        budget.clear(device.address)
        budget.recordRecoverableFailure(device.address, System.currentTimeMillis() - 30_000)
        main.idleFor(1, TimeUnit.SECONDS)
        val pending = checkNotNull((field("peripheralReadValues").get(controller) as Map<*, *>)[device.address])
        assertTrue(pending.javaClass.getDeclaredField("eventInfoOnly").apply { isAccessible = true }.getBoolean(pending))
    }

    @Test
    fun disconnectDuringDisplayIdAcrossEninReleasesUnreadAttempt() {
        checkBoundaryRetry {
            callback.onConnectionStateChange(gatt, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun refusedRpidStillAttemptsEventInfoRead() {
        rejectRead("eventInfoCharUuid")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        callback.onCharacteristicRead(gatt, characteristic("rpidCharUuid").apply { setValue(ByteArray(16)) }, BluetoothGatt.GATT_SUCCESS)

        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        val now = System.currentTimeMillis()
        assertTrue(!budget.canStart(device.address, now))
        assertTrue(budget.canStart(device.address, now + 30_000))
        assertTrue((field("knownPeers").get(controller) as Map<*, *>).isEmpty())
        assertTrue(shadow.isClosed)
    }

    @Test
    fun boundaryRetryCanReadEventInfoAndRetainsPreviousFailure() {
        checkBoundaryRetry {
            callback.onCharacteristicRead(gatt, characteristic("displayIdCharUuid").apply { setValue(ByteArray(4)) }, BluetoothGatt.GATT_SUCCESS)
            assertTrue((field("pendingBoundaryRetryDevices").get(controller) as Map<*, *>).containsKey(device.address))
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun checkBoundaryRetry(complete: () -> Unit) {
        rejectRead("eventInfoCharUuid")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        val pending = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        values.getDeclaredField("rpid").apply { isAccessible = true }.set(pending, ByteArray(17) { 1 })
        values.getDeclaredField("rpidReadStartedAtMs").apply { isAccessible = true }.set(pending, 1_799_000L)
        values.getDeclaredField("rpidReadCompletedAtMs").apply { isAccessible = true }.set(pending, 1_800_000L)
        values.getDeclaredField("waitingForDisplayId").apply { isAccessible = true }.setBoolean(pending, true)
        reads[device.address] = pending
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        val now = System.currentTimeMillis()
        budget.recordRecoverableFailure(device.address, now - 31_000)
        assertTrue(budget.beginAttempt(device.address, now))
        complete()
        assertTrue(budget.beginAttempt(device.address, now + 1_000))
        budget.recordSuccessfulAttempt(device.address, now + 1_000)
        assertTrue(!budget.canStart(device.address, now + 60_000))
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
    @Suppress("UNCHECKED_CAST")
    fun refusedRpidRetryCanReachB005WithoutExtendingResolutionBackoff() {
        rejectRead("eventInfoCharUuid")
        val reads = field("peripheralReadValues").get(controller) as MutableMap<String, Any>
        val values = controller.javaClass.declaredClasses.single { it.simpleName == "GattReadValues" }
        reads[device.address] = values.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        field("isScanning").setBoolean(controller, true)
        callback.onCharacteristicRead(gatt, characteristic("rpidCharUuid").apply { setValue(ByteArray(16)) }, BluetoothGatt.GATT_SUCCESS)
        val until = field("resolutionBackoffUntilMs").get(controller) as Map<String, Long>
        val original = until.getValue(device.address)
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        main.idleFor(29, java.util.concurrent.TimeUnit.SECONDS)
        assertNull(field("activeGatt").get(controller))
        // Handler time and wall time are separate clocks in Robolectric.
        val budget = field("eventInfoRetryBudget").get(controller) as BarnardEventInfoRetryBudget
        budget.clear(device.address)
        budget.recordRecoverableFailure(device.address, System.currentTimeMillis() - 30_000)
        main.idleFor(1, java.util.concurrent.TimeUnit.SECONDS)
        val retry = field("activeGatt").get(controller) as BluetoothGatt
        val retryShadow = Shadow.extract<ShadowBluetoothGatt>(retry)
        retryShadow.addDiscoverableService(service)
        retryShadow.setGattCallback(object : BluetoothGattCallback() {})
        callback.onConnectionStateChange(retry, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
        callback.onCharacteristicRead(retry, characteristic("eventCodeHashCharUuid"), BluetoothGatt.GATT_SUCCESS)
        assertTrue(retryShadow.isClosed)
        assertTrue(until.getValue(device.address) == original)
        assertTrue(!budget.canStart(device.address, System.currentTimeMillis() + 60_000))
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun disconnectedCentralLeavesNoEventInfoState() {
        val server = startWhileAdvertising(firstStart = true)
        val cb = server.gattServerCallback
        cb.onConnectionStateChange(device, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
        cb.onConnectionStateChange(device, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_DISCONNECTED)
        for (member in controller.javaClass.declaredFields.filter { it.name.startsWith("eventInfo") }) {
            member.isAccessible = true
            val state = member.get(controller) as? Map<*, *> ?: continue
            assertTrue(member.name, state.isEmpty())
        }
    }

    @Test
    @Config(shadows = [PendingGattServer::class])
    fun snapshotExpiresThirtySecondsAfterLastContinuationWithoutAnotherRead() {
        controller.joinEvent("fake-event")
        controller.configureEventInfoServing(true, true, "Example")
        val server = startWhileAdvertising(firstStart = true)
        val info = characteristic("eventInfoCharUuid")
        val snapshots = field("eventInfoSnapshots").get(controller) as Map<*, *>
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        server.gattServerCallback.onCharacteristicReadRequest(device, 1, 0, info)
        main.idleFor(20, java.util.concurrent.TimeUnit.SECONDS)
        server.gattServerCallback.onCharacteristicReadRequest(device, 2, 1, info)
        main.idleFor(29, java.util.concurrent.TimeUnit.SECONDS)
        assertTrue(snapshots.size == 1)
        main.idleFor(1, java.util.concurrent.TimeUnit.SECONDS)
        assertTrue(snapshots.isEmpty())
    }

    @Test
    @Config(shadows = [PendingGattServer::class, FailingAdvertiser::class])
    fun stopClosesRebuiltServerWhenConcurrentAdvertiseStartThrows() {
        val adapter = BluetoothAdapter.getDefaultAdapter()
        Shadow.extract<ShadowBluetoothAdapter>(adapter).apply {
            setEnabled(true)
            setIsMultipleAdvertisementSupported(true)
        }
        val advertiser = Shadow.extract<FailingAdvertiser>(adapter.bluetoothLeAdvertiser)
        val registration = field("serviceRegistration").get(controller) as BarnardV2Policy.ServiceRegistration<*>
        val pending = registration.javaClass.getDeclaredField("pending").apply { isAccessible = true }
        fun server() = Shadow.extract<ShadowBluetoothGattServer>(pending.get(registration) as BluetoothGattServer)

        val start = FutureTask<Unit> {
            try {
                controller.startAdvertise()
                throw AssertionError("Expected startAdvertising to throw")
            } catch (e: IllegalStateException) {
                assertEquals("test start failure", e.message)
            }
        }
        Thread(start).apply { isDaemon = true }.start()
        assertTrue(advertiser.started.await(5, TimeUnit.SECONDS))
        val first = server()
        controller.joinEvent("fake-event")
        assertTrue(first.isClosed)
        val joined = server()
        controller.leaveEvent()
        assertTrue(joined.isClosed)
        val last = server()
        // Stop has claimed this callback but has not yet cleared the server.
        advertiser.duringStop = {
            advertiser.fail.countDown()
            start.get(5, TimeUnit.SECONDS)
        }
        controller.stopAdvertise()
        assertTrue(last.isClosed)
        assertTrue(!registration.hasServer())
        assertTrue(!controller.getState().isAdvertising)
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

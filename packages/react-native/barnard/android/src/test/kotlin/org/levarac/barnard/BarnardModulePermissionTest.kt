// Use of this source code is governed by a BSD-style license.

package org.levarac.barnard

import android.Manifest
import android.app.Activity
import android.app.Application
import androidx.test.core.app.ApplicationProvider
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.core.PermissionAwareActivity
import com.facebook.react.modules.core.PermissionListener
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

internal class DelayedPermissionActivity : Activity(), PermissionAwareActivity {
    val requested = CountDownLatch(1)
    val fail = CountDownLatch(1)
    lateinit var result: () -> Boolean

    override fun requestPermissions(permissions: Array<out String>, requestCode: Int, listener: PermissionListener) {
        val first = requested.count != 0L
        result = { listener.onRequestPermissionsResult(requestCode, permissions, intArrayOf(-1)) }
        if (first) {
            requested.countDown()
            assertTrue(fail.await(10, TimeUnit.SECONDS))
            throw IllegalStateException("first request failed after its result")
        }
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28], shadows = [TestArguments::class], instrumentedPackages = ["com.facebook.react.bridge"])
internal class BarnardModulePermissionTest {
    @Test
    fun lateFailureCannotRejectAnAnsweredPromiseOrClearItsReplacement() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        Shadows.shadowOf(app).denyPermissions(Manifest.permission.ACCESS_FINE_LOCATION)
        val context = ReactApplicationContext(app)
        val activity = Robolectric.buildActivity(DelayedPermissionActivity::class.java).setup().get()
        context.onHostResume(activity)
        val module = BarnardModule(context)
        val calls = mutableListOf<String>()
        fun promise(name: String) = Proxy.newProxyInstance(
            Promise::class.java.classLoader, arrayOf(Promise::class.java)
        ) { _, method, _ ->
            calls.add("$name.${method.name}")
            null
        } as Promise

        val first = FutureTask<Unit> { module.requestPermissions(promise("first")) }
        Thread(first).apply { isDaemon = true }.start()
        assertTrue(activity.requested.await(5, TimeUnit.SECONDS))
        val firstResult = activity.result
        assertTrue(firstResult())
        module.requestPermissions(promise("second"))
        activity.fail.countDown()
        first.get(5, TimeUnit.SECONDS)
        assertFalse(firstResult())
        assertTrue(activity.result())
        assertFalse(activity.result())
        assertEquals(listOf("first.resolve", "second.resolve"), calls)
    }

    @Test
    fun grantWithoutForwardedResultCompletesBothRequests() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val module = BarnardModule(ReactApplicationContext(app))
        val calls = mutableListOf<String>()
        fun promise(name: String) = Proxy.newProxyInstance(
            Promise::class.java.classLoader, arrayOf(Promise::class.java)
        ) { _, method, args ->
            assertEquals("resolve", method.name)
            val status = args!![0] as WritableMap
            assertEquals(0, status.getArray("missingPermissions")!!.size())
            calls.add(name)
            null
        } as Promise
        module.javaClass.getDeclaredField("pendingPermissionPromise").apply {
            isAccessible = true
            set(module, promise("pending"))
        }
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        Shadows.shadowOf(app).grantPermissions(permission)
        module.requestPermissions(promise("current"))
        assertEquals(listOf("pending", "current"), calls)
        assertFalse(module.onRequestPermissionsResult(0xB4D, arrayOf(permission), intArrayOf(0)))
    }
}

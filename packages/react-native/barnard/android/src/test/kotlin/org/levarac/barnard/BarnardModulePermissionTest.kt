// Use of this source code is governed by a BSD-style license.

package org.levarac.barnard

import android.Manifest
import android.app.Application
import androidx.test.core.app.ApplicationProvider
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.WritableMap
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28], shadows = [TestArguments::class], instrumentedPackages = ["com.facebook.react.bridge"])
internal class BarnardModulePermissionTest {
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

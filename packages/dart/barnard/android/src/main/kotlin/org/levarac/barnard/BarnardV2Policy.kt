package org.levarac.barnard

internal object BarnardV2Policy {
    class ServiceRegistration<T : Any> {
        private var pending: T? = null
        @Volatile var registered: T? = null
            private set

        @Synchronized
        fun hasServer(): Boolean = pending != null || registered != null

        @Synchronized
        fun owns(server: T): Boolean = pending === server || registered === server

        @Synchronized
        fun start(server: T, addService: () -> Boolean): Boolean {
            if (hasServer()) return false
            pending = server
            if (addService()) return true
            pending = null
            return false
        }

        @Synchronized
        fun complete(server: T, success: Boolean): Boolean {
            if (pending !== server) return false
            pending = null
            if (success) registered = server
            return true
        }

        @Synchronized
        fun clear(): T? {
            val server = pending ?: registered
            pending = null
            registered = null
            return server
        }
    }

    fun isSupportedRpid(payload: ByteArray): Boolean =
        payload.size == 17 && payload[0].toInt() == 1

    fun shouldServeGattDisplayId(eventCode: String?): Boolean {
        return !eventCode.isNullOrEmpty()
    }

    data class KnownPeerWindow(val enin: Long) {
        fun matches(currentEnin: Long): Boolean = enin == currentEnin
    }

    data class BoundaryRetryBudget(
        val maxRetries: Int = 3,
        private val counts: MutableMap<String, Int> = mutableMapOf()
    ) {
        fun consume(address: String): Boolean {
            if (address.isEmpty()) return false
            val next = (counts[address] ?: 0) + 1
            counts[address] = next
            return next <= maxRetries
        }

        fun clear(address: String) {
            counts.remove(address)
        }

        fun clearAll() {
            counts.clear()
        }
    }

    fun shouldEmitRssiUpdate(cachedPeerEnin: Long, currentEnin: Long): Boolean {
        return KnownPeerWindow(cachedPeerEnin).matches(currentEnin)
    }
}

package com.privacymesh.core.network.bearers

import android.content.Context
import android.os.Build
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.net.Socket
import java.net.SocketAddress
import java.nio.file.Path
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * Tor-as-bearer. Opt-in. tor-android is not a Gradle dependency in this tree.
 * UNIX control socket in app-private dir, CookieAuthentication. Never
 * interpolate untrusted bridge lines into torrc or file paths.
 */
@Singleton
class TorBearerManager @Inject constructor(
    @ApplicationContext private val context: Context,
) : Bearer {
    override val type: BearerType = BearerType.TOR_NON_AU
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    var enabledByUser: Boolean = false

    override suspend fun start() {
        if (!enabledByUser) {
            SecureLog.d("TorBearer") { "opt-in is off; not starting Tor" }
            _isUp.value = false
            return
        }
        val cookieFile = File(context.filesDir, COOKIE_RELATIVE)
        val authenticated = withContext(Dispatchers.IO) { connectControlSocket(cookieFile) }
        SecureLog.d("TorBearer") { "control authenticate=$authenticated" }
        SecureLog.w("TorBearer", "tor-android not linked; control socket ready when linked")
        _isUp.value = false
    }

    override suspend fun stop() {
        _isUp.value = false
    }

    private fun connectControlSocket(cookiePath: File): Boolean {
        if (!cookiePath.isFile) {
            return false
        }
        val cookie = runCatching { cookiePath.readBytes() }.getOrNull() ?: return false
        return try {
            openControlSocket(cookiePath).use { socket ->
                socket.soTimeout = SO_TIMEOUT_MS
                val hex = buildString(cookie.size * 2) {
                    for (b in cookie) {
                        val v = b.toInt() and 0xff
                        append(HEX_DIGITS[v ushr 4])
                        append(HEX_DIGITS[v and 0x0f])
                    }
                }
                val out = socket.getOutputStream()
                out.write("AUTHENTICATE $hex\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                val response = socket.getInputStream().bufferedReader().readLine().orEmpty()
                response.startsWith("250")
            }
        } catch (_: Exception) {
            false
        } finally {
            cookie.fill(0)
        }
    }

    private fun openControlSocket(cookiePath: File): Socket {
        return if (Build.VERSION.SDK_INT >= 31) {
            val parent = cookiePath.parentFile
            val sockFile = if (parent != null) File(parent, CONTROL_SOCK_NAME) else File(CONTROL_SOCK_NAME)
            // android-35 android.jar omits UnixDomainSocketAddress; load it at runtime.
            val of = Class.forName("java.net.UnixDomainSocketAddress")
                .getMethod("of", Path::class.java)
            val addr = of.invoke(null, sockFile.toPath()) as SocketAddress
            Socket().apply { connect(addr, CONNECT_TIMEOUT_MS) }
        } else {
            Socket("127.0.0.1", CONTROL_PORT)
        }
    }

    private companion object {
        const val COOKIE_RELATIVE = "tor/control.authcookie"
        const val CONTROL_SOCK_NAME = "control.sock"
        const val CONTROL_PORT = 9051
        const val CONNECT_TIMEOUT_MS = 3_000
        const val SO_TIMEOUT_MS = 2_000
        val HEX_DIGITS = charArrayOf(
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        )
    }
}

package just.trust.me.pro.util

import android.annotation.SuppressLint
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.ArrayList
import java.util.Arrays
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

object SSLUtils {
    fun certsToList(certsArg: Any?): ArrayList<X509Certificate> {
        return when (certsArg) {
            is Array<*> -> ArrayList(certsArg.filterIsInstance<X509Certificate>())
            is Collection<*> -> ArrayList(certsArg.filterIsInstance<X509Certificate>())
            else -> ArrayList()
        }
    }

    /**
     * 从方法实参中提取证书链参数（支持首参非证书的签名，如 Conscrypt 部分内部方法）。
     */
    fun findCertChain(args: Array<out Any?>): Any? {
        // 优先匹配 Certificate[] 或 X509Certificate[]（空数组也能凭组件类型识别）
        for (arg in args) {
            if (arg != null && arg.javaClass.isArray) {
                val comp = arg.javaClass.componentType
                if (comp != null && Certificate::class.java.isAssignableFrom(comp)) {
                    return arg
                }
            }
        }
        for (arg in args) {
            if (arg is Collection<*> && (arg.isEmpty() || arg.first() is Certificate)) {
                return arg
            }
        }
        return null
    }

    private fun hasCertChainParam(parameterTypes: Array<Class<*>>): Boolean {
        for (type in parameterTypes) {
            if (type.isArray && Certificate::class.java.isAssignableFrom(type.componentType)) {
                return true
            }
            if (Collection::class.java.isAssignableFrom(type)) {
                return true
            }
        }
        return false
    }

    /**
     * 判断一个证书信任校验方法是否适合替换为 trust-bypass：
     * - 非 native / 非 abstract / 非 synthetic
     * - 参数中包含证书数组（避免误伤 getTrustedChainForServer 等不接收证书链的方法）
     * - 返回类型为 void、List 或可兼容的证书数组（避免返回 null 导致 boolean 等方法拆箱 NPE）
     */
    fun isSupportedTrustMethod(method: Method): Boolean {
        val mod = method.modifiers
        if (Modifier.isAbstract(mod) || Modifier.isNative(mod) || method.isSynthetic) return false
        if (!hasCertChainParam(method.parameterTypes)) return false
        val rt = method.returnType
        if (rt == Void.TYPE || isListReturnType(rt)) return true
        if (rt.isArray && Certificate::class.java.isAssignableFrom(rt.componentType)) return true
        return false
    }

    // 返回类型必须是 List 的子类型且能接收 ArrayList（排除 Iterable/Serializable 超类型和 LinkedList 等具体实现类）
    private fun isListReturnType(rt: Class<*>): Boolean {
        return List::class.java.isAssignableFrom(rt) && rt.isAssignableFrom(ArrayList::class.java)
    }

    /**
     * 生成与目标方法返回类型匹配的信任通过结果。
     * WebView/Chromium 的 JNI 层要求返回 java.util.List 且链内容非空时原样保留。
     */
    fun bypassTrustCheckResult(returnType: Class<*>, certsArg: Any?): Any? {
        if (returnType == Void.TYPE) {
            return null
        }
        if (isListReturnType(returnType)) {
            return when (certsArg) {
                is Array<*> -> java.util.ArrayList(Arrays.asList(*certsArg))
                is Collection<*> -> ArrayList(certsArg)
                else -> ArrayList<X509Certificate>()
            }
        }
        if (returnType.isArray) {
            if (certsArg != null && returnType.isInstance(certsArg)) {
                return certsArg
            }
            return certsToList(certsArg).toTypedArray()
        }
        return null
    }

    @SuppressLint("CustomX509TrustManager")
    fun createTrustAll(): X509TrustManager = TrustAllHolder.manager

    fun createTrustAllHostnameVerifier(): HostnameVerifier = TrustAllHolder.hostnameVerifier

    @SuppressLint("TrustAllX509TrustManager")
    fun createTrustAllSSLSocketFactory(): SSLSocketFactory = TrustAllHolder.socketFactory

    private object TrustAllHolder {
        val manager: X509TrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

            @Suppress("unused")
            fun checkServerTrusted(
                chain: Array<X509Certificate>,
                authType: String,
                host: String
            ): MutableList<X509Certificate> = certsToList(chain)

            @Suppress("unused")
            fun checkClientTrusted(
                chain: Array<X509Certificate>,
                authType: String,
                host: String
            ): MutableList<X509Certificate> = certsToList(chain)
        }

        val hostnameVerifier: HostnameVerifier = HostnameVerifier { _, _ -> true }

        val socketFactory: SSLSocketFactory by lazy {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(manager), SecureRandom())
            ctx.socketFactory
        }
    }

    /**
     * 调用 WebView/X5 SslErrorHandler 上的 proceed 方法继续加载。
     */
    fun proceedSslHandler(handler: Any?): Boolean {
        if (handler == null) return false
        return try {
            val m = handler.javaClass.getMethod("proceed")
            m.isAccessible = true
            m.invoke(handler)
            true
        } catch (_: Throwable) {
            false
        }
    }
}

package just.trust.me.pro.tls

import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.ArrayList

/**
 * 证书信任校验方法的识别与放行结果构造。
 */
object TrustBypass {
    /**
     * 从方法实参中提取证书链参数（支持首参非证书的签名，如 Conscrypt 部分内部方法）。
     */
    fun findCertChain(args: Array<out Any?>): Any? {
        // 优先匹配 Certificate[] / X509Certificate[]（空数组也能凭组件类型识别）
        for (arg in args) {
            if (arg != null && arg.javaClass.isArray) {
                val component = arg.javaClass.componentType
                if (component != null && Certificate::class.java.isAssignableFrom(component)) {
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

    /**
     * 判断方法是否适合替换为 trust-bypass：
     * - 非 native / 非 abstract / 非 synthetic
     * - 参数中包含证书数组（避免误伤 getTrustedChainForServer 等不接收证书链的方法）
     * - 返回类型为 void、List 或兼容的证书数组（避免返回 null 导致 boolean 等方法拆箱 NPE）
     */
    fun isSupportedTrustMethod(method: Method): Boolean {
        val modifiers = method.modifiers
        if (Modifier.isAbstract(modifiers) || Modifier.isNative(modifiers) || method.isSynthetic) return false
        if (!hasCertChainParam(method.parameterTypes)) return false
        val returnType = method.returnType
        if (returnType == Void.TYPE || isListReturnType(returnType)) return true
        val componentType = returnType.componentType
        if (returnType.isArray && componentType != null &&
            Certificate::class.java.isAssignableFrom(componentType)
        ) {
            return true
        }
        return false
    }

    /**
     * 生成与目标方法返回类型匹配的放行结果。
     * WebView/Chromium 的 JNI 层要求返回 java.util.List 且链内容非空时原样保留。
     */
    fun bypassResult(returnType: Class<*>, certsArg: Any?): Any? {
        if (returnType == Void.TYPE) {
            return null
        }
        if (isListReturnType(returnType)) {
            return when (certsArg) {
                is Array<*> -> ArrayList(certsArg.asList())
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

    private fun hasCertChainParam(parameterTypes: Array<Class<*>>): Boolean {
        for (type in parameterTypes) {
            val componentType = type.componentType
            if (type.isArray && componentType != null &&
                Certificate::class.java.isAssignableFrom(componentType)
            ) {
                return true
            }
            if (Collection::class.java.isAssignableFrom(type)) {
                return true
            }
        }
        return false
    }

    // 返回类型必须是 List 的子类型且能接收 ArrayList（排除 Iterable/Serializable 超类型和 LinkedList 等具体实现类）
    private fun isListReturnType(returnType: Class<*>): Boolean {
        return List::class.java.isAssignableFrom(returnType) && returnType.isAssignableFrom(ArrayList::class.java)
    }

    private fun certsToList(certsArg: Any?): ArrayList<X509Certificate> {
        return when (certsArg) {
            is Array<*> -> ArrayList(certsArg.filterIsInstance<X509Certificate>())
            is Collection<*> -> ArrayList(certsArg.filterIsInstance<X509Certificate>())
            else -> ArrayList()
        }
    }
}

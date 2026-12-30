package just.trust.me.pro.tls

import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.security.cert.Certificate

/**
 * 按 JVM 签名形态识别被 R8 重命名/重定位的 OkHttp CertificatePinner 及其放行方式，
 * 不依赖类名、字段名与方法名。
 */
object PinnerSignature {
    enum class Bypass {
        SKIP_VOID,
        RETURN_TRUE,
        EMPTY_LIST
    }

    fun isCertificatePinner(clazz: Class<*>): Boolean {
        if (clazz.isInterface || clazz.isEnum || clazz.isAnnotation || Modifier.isAbstract(clazz.modifiers)) {
            return false
        }
        val methods = clazz.declaredMethods
        // 必须存在证书校验方法；仅有 findMatchingPins 形态不足以认定
        if (methods.none { bypassOf(it).let { b -> b != null && b != Bypass.EMPTY_LIST } }) return false
        // OkHttp 2/3/4/5 的 CertificatePinner 都有自身类型的静态默认实例（DEFAULT 字段或静态工厂）
        val hasDefaultInstance =
            clazz.declaredFields.any { Modifier.isStatic(it.modifiers) && it.type == clazz } ||
                methods.any {
                    Modifier.isStatic(it.modifiers) && !it.isSynthetic &&
                        it.parameterTypes.isEmpty() && it.returnType == clazz
                }
        if (!hasDefaultInstance) return false
        // pin 集合字段同时存在，进一步排除仅方法签名相似的普通业务类
        return clazz.declaredFields.any {
            !Modifier.isStatic(it.modifiers) && Collection::class.java.isAssignableFrom(it.type)
        }
    }

    /** 识别可放行的 pinner 方法；不匹配返回 null。 */
    fun bypassOf(method: Method): Bypass? {
        if (method.isSynthetic || method.isBridge) return null
        if (Modifier.isStatic(method.modifiers) ||
            Modifier.isAbstract(method.modifiers) ||
            Modifier.isNative(method.modifiers)
        ) {
            return null
        }
        val params = method.parameterTypes
        // check(String, List<Certificate>) / check(String, Certificate...) / check(String, Function0) / check(String, List, ...)
        if (params.size >= 2 && params[0] == String::class.java && isCertificateSource(params[1])) {
            return when (method.returnType) {
                Void.TYPE -> Bypass.SKIP_VOID
                Boolean::class.javaPrimitiveType, java.lang.Boolean::class.java -> Bypass.RETURN_TRUE
                else -> null
            }
        }
        // findMatchingPins(String): List<Pin>
        if (params.size == 1 && params[0] == String::class.java &&
            List::class.java.isAssignableFrom(method.returnType)
        ) {
            return Bypass.EMPTY_LIST
        }
        return null
    }

    private fun isCertificateSource(type: Class<*>): Boolean {
        if (Collection::class.java.isAssignableFrom(type)) return true
        if (type.name == "kotlin.jvm.functions.Function0") return true
        val component = type.componentType
        return type.isArray && component != null && Certificate::class.java.isAssignableFrom(component)
    }
}

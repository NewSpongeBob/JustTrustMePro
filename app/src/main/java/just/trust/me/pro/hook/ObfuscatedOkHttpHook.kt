package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.PinnerSignature
import just.trust.me.pro.util.Logger
import java.lang.reflect.Field
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

/**
 * 主动发现被 R8 重命名/重定位的 OkHttp CertificatePinner。
 *
 * TLS 建连触发时，从调用栈的应用类出发，沿字段类型图有限广度遍历，按 JVM 签名形态识别
 * pinner 并直接放行其校验方法，不依赖类名、字段名或方法名，也不等第一次异常。
 */
object ObfuscatedOkHttpHook : Hook() {
    private val TLS_SOCKET_FACTORY_CLASSES = listOf(
        "com.android.org.conscrypt.OpenSSLSocketFactoryImpl",
        "org.conscrypt.OpenSSLSocketFactoryImpl"
    )
    private const val MAX_ATTEMPTS = 16
    private const val MAX_SEEDS = 4
    private const val MAX_DEPTH = 4
    private const val MAX_CLASSES = 256

    private val IGNORED_PREFIXES = listOf(
        "just.trust.me.pro.",
        "de.robv.android.xposed.",
        "org.lsposed.",
        "io.github.libxposed.",
        "java.",
        "javax.",
        "android.",
        "androidx.",
        "com.android.",
        "kotlin.",
        "kotlinx.",
        "dalvik.",
        "sun."
    )

    private val attempts = AtomicInteger(0)

    @Volatile
    private var resolved = false

    private val emptyListReplacement = object : XC_MethodReplacement() {
        override fun replaceHookedMethod(param: MethodHookParam): Any = Collections.emptyList<Any>()
    }

    override fun install(lpparam: LoadPackageParam) {
        val classLoader = lpparam.classLoader
        val factory = TLS_SOCKET_FACTORY_CLASSES.firstNotNullOfOrNull { findClassOrNull(it, classLoader) }
            ?: return
        tryHook("ObfuscatedOkHttp.tlsCreateSocket") {
            var hooked = 0
            for (method in factory.declaredMethods) {
                if (method.name != "createSocket" || method.isSynthetic) continue
                val callback = object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        if (!resolved) discover(classLoader)
                    }
                }
                if (hookOnce(method, callback) || isHooked(method)) hooked++
            }
            if (hooked == 0) throw IllegalStateException("no createSocket method hooked")
        }
    }

    @Synchronized
    private fun discover(classLoader: ClassLoader) {
        if (resolved || attempts.incrementAndGet() > MAX_ATTEMPTS) return
        try {
            val seeds = Thread.currentThread().stackTrace
                .asSequence()
                .map { it.className }
                .distinct()
                .filter { !isIgnored(it) }
                .take(MAX_SEEDS)
                .mapNotNull { findClassOrNull(it, classLoader) }
                .filter { it.classLoader != null }
                .toList()
            if (seeds.isEmpty()) return

            val visited = HashSet<Class<*>>()
            val queue = ArrayDeque<Pair<Class<*>, Int>>()
            seeds.forEach { queue.addLast(it to 0) }
            while (queue.isNotEmpty() && visited.size < MAX_CLASSES) {
                val (clazz, depth) = queue.removeFirst()
                if (!visited.add(clazz)) continue
                if (PinnerSignature.isCertificatePinner(clazz)) {
                    if (hookPinner(clazz)) {
                        resolved = true
                        return
                    }
                    continue
                }
                if (depth >= MAX_DEPTH) continue
                for (type in fieldTypes(clazz)) {
                    if (type.isPrimitive || isIgnored(type.name) || type.classLoader == null) continue
                    if (type !in visited) queue.addLast(type to depth + 1)
                }
            }
        } catch (t: Throwable) {
            Logger.debug("Obfuscated OkHttp discovery error: ${t.message}")
        }
    }

    private fun hookPinner(clazz: Class<*>): Boolean {
        var hooked = 0
        for (method in clazz.declaredMethods) {
            val replacement = when (PinnerSignature.bypassOf(method)) {
                PinnerSignature.Bypass.SKIP_VOID -> XC_MethodReplacement.DO_NOTHING
                PinnerSignature.Bypass.RETURN_TRUE -> XC_MethodReplacement.returnConstant(true)
                PinnerSignature.Bypass.EMPTY_LIST -> emptyListReplacement
                null -> null
            } ?: continue
            if (hookOnce(method, replacement) || isHooked(method)) hooked++
        }
        if (hooked > 0) {
            Logger.info("Obfuscated CertificatePinner hooked: ${clazz.name} ($hooked methods)")
        }
        return hooked > 0
    }

    private fun fieldTypes(clazz: Class<*>): List<Class<*>> {
        val fields: Array<Field> = try {
            clazz.declaredFields
        } catch (_: Throwable) {
            return emptyList()
        }
        val types = ArrayList<Class<*>>(fields.size)
        for (field in fields) {
            try {
                types.add(field.type)
            } catch (_: Throwable) {
                // 字段类型所属类可能尚未加载，忽略该字段
            }
        }
        return types
    }

    private fun isIgnored(className: String): Boolean =
        IGNORED_PREFIXES.any { className.startsWith(it) }
}

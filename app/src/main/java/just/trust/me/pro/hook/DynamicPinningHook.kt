package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.Logger
import java.lang.reflect.Modifier
import java.util.Collections

/**
 * 动态兜底：App 代码在证书校验失败并直接抛出 SSLPeerUnverifiedException 时，
 * 自动 hook 该抛出点方法（void 跳过 / boolean 返回 true）。
 *
 * 仅处理异常构造器的直接调用方，不向外层业务方法回溯，避免误伤 run()/interceptor 等流程方法；
 * 仅作用于 App ClassLoader 中的类。
 */
object DynamicPinningHook : Hook() {
    private const val EXCEPTION_CLASS = "javax.net.ssl.SSLPeerUnverifiedException"
    private val HOOK_INFRA_PREFIXES = listOf(
        "just.trust.me.pro.",
        "de.robv.android.xposed.",
        "org.lsposed.",
        "io.github.libxposed."
    )
    private val IGNORED_PREFIXES = listOf(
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
    private val UNSAFE_CALLER_NAMES = setOf(
        "run", "call", "execute", "invoke", "start", "dispatch",
        "<init>", "<clinit>"
    )
    private val inspectedCallers = Collections.synchronizedSet(HashSet<String>())

    override fun install(lpparam: LoadPackageParam) {
        val cl = lpparam.classLoader
        val exceptionClass = findClassOrNull(EXCEPTION_CLASS, cl) ?: return
        tryHook("SSLPeerUnverifiedException dynamic fallback") {
            for (constructor in exceptionClass.declaredConstructors) {
                hookOnce(constructor, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        inspectCaller(cl)
                    }
                })
            }
        }
    }

    private fun inspectCaller(classLoader: ClassLoader) {
        val stack = Throwable().stackTrace
        val frame = stack.firstOrNull { !isHookInfra(it.className) } ?: return
        val className = frame.className
        val methodName = frame.methodName
        if (methodName in UNSAFE_CALLER_NAMES || methodName.startsWith("<")) return
        if (isIgnored(className)) return
        val key = "$className#$methodName"
        if (!inspectedCallers.add(key)) return
        val clazz = findClassOrNull(className, classLoader) ?: return
        // 仅处理 App / 插件 ClassLoader 中的类，跳过系统与框架类
        if (clazz.classLoader == null) return
        hookCallerMethods(clazz, methodName)
    }

    private fun hookCallerMethods(clazz: Class<*>, methodName: String) {
        for (method in clazz.declaredMethods) {
            if (method.name != methodName || method.isSynthetic) continue
            if (Modifier.isAbstract(method.modifiers) || Modifier.isNative(method.modifiers)) continue
            val replacement = when (method.returnType) {
                Void.TYPE -> XC_MethodReplacement.DO_NOTHING
                Boolean::class.javaPrimitiveType,
                java.lang.Boolean::class.java -> XC_MethodReplacement.returnConstant(true)
                else -> null
            } ?: continue
            if (hookOnce(method, replacement)) {
                Logger.info("Dynamic pinning bypass: ${clazz.name}.${method.name}()")
            }
        }
    }

    private fun isHookInfra(className: String): Boolean =
        HOOK_INFRA_PREFIXES.any { className.startsWith(it) }

    private fun isIgnored(className: String): Boolean =
        IGNORED_PREFIXES.any { className.startsWith(it) }
}

package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.tls.TrustBypass
import just.trust.me.pro.util.Logger
import java.lang.reflect.Member
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/**
 * Xposed hook 基类：统一日志、去重、类查找与证书校验方法的通用替换逻辑。
 */
abstract class Hook {
    abstract fun install(lpparam: LoadPackageParam)

    protected fun tryHook(name: String, block: () -> Unit) {
        try {
            block()
            Logger.hook(name, true)
        } catch (e: Throwable) {
            Logger.hook(name, false, e)
        }
    }

    /**
     * 按方法名批量 hook 类自身声明的证书信任校验方法，注入 trust-all 结果。
     * 返回命中（含此前已 hook）的方法数。
     */
    protected fun hookTrustChecks(clazz: Class<*>, methodNames: Set<String>, tag: String): Int {
        var hooked = 0
        val methods = clazz.declaredMethods.filter {
            it.name in methodNames && TrustBypass.isSupportedTrustMethod(it)
        }
        for (method in methods) {
            val desc = "$tag.${method.name}(${method.parameterTypes.joinToString { it.simpleName }})"
            val ok = hookOnce(method, object : XC_MethodReplacement() {
                override fun replaceHookedMethod(param: MethodHookParam): Any? {
                    return TrustBypass.bypassResult(method.returnType, TrustBypass.findCertChain(param.args))
                }
            })
            if (ok) {
                hooked++
                Logger.debug("✓ Hook: $desc")
            } else if (isHooked(method)) {
                hooked++
            } else {
                Logger.debug("✗ Hook failed: $desc")
            }
        }
        return hooked
    }

    /**
     * 将类中所有 verify 方法替换为放行：boolean 返回 true，void 直接跳过。
     */
    protected fun hookVerifyMethods(clazz: Class<*>): Int {
        var hooked = 0
        for (method in clazz.declaredMethods) {
            if (method.name != "verify" || method.isSynthetic) continue
            if (Modifier.isAbstract(method.modifiers) || Modifier.isNative(method.modifiers)) continue
            val replacement = when (method.returnType) {
                Boolean::class.javaPrimitiveType,
                java.lang.Boolean::class.java -> XC_MethodReplacement.returnConstant(true)
                Void.TYPE -> XC_MethodReplacement.DO_NOTHING
                else -> null
            } ?: continue
            if (hookOnce(method, replacement) || isHooked(method)) hooked++
        }
        return hooked
    }

    companion object {
        fun findClassOrNull(name: String, classLoader: ClassLoader): Class<*>? {
            return try {
                Class.forName(name, false, classLoader)
            } catch (_: Throwable) {
                try {
                    Class.forName(name, false, null)
                } catch (_: Throwable) {
                    null
                }
            }
        }

        fun hookOnce(member: Member, callback: XC_MethodHook): Boolean =
            HookRegistry.hookMethodOnce(member, callback)

        fun isHooked(member: Member): Boolean = HookRegistry.isHooked(member)
    }
}

internal object HookRegistry {
    // Member.equals/hashCode 按声明类与签名比较，可正确跨反射实例去重
    private val hooked = HashSet<Member>()

    @Synchronized
    fun hookMethodOnce(member: Member, callback: XC_MethodHook): Boolean {
        if (hooked.contains(member)) return false
        return try {
            XposedBridge.hookMethod(member, callback)
            hooked.add(member)
            true
        } catch (e: Throwable) {
            val name = (member as? Method)?.let { "${member.declaringClass.simpleName}.${it.name}" } ?: member.toString()
            Logger.debug("hookMethod error $name: ${e.message}")
            false
        }
    }

    @Synchronized
    fun isHooked(member: Member): Boolean = hooked.contains(member)
}

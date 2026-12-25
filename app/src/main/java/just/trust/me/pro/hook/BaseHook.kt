package just.trust.me.pro.hook

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.util.LogUtils
import just.trust.me.pro.util.SSLUtils
import java.lang.reflect.Member
import java.lang.reflect.Method

abstract class BaseHook {
    protected fun tryHook(hookName: String, showSuccess: Boolean = true, block: () -> Unit) {
        try {
            block()
            if (showSuccess) {
                LogUtils.hook(hookName, true)
            }
        } catch (e: Throwable) {
            LogUtils.hook(hookName, false, e)
        }
    }

    /**
     * 按方法名批量 hook 类自身的声明方法（含私有重载），用参数中的证书链生成类型匹配的返回结果。
     */
    protected fun hookTrustMethods(clazz: Class<*>, methodNames: Set<String>, tag: String): Int {
        var count = 0
        val methods = clazz.declaredMethods.filter { it.name in methodNames && SSLUtils.isSupportedTrustMethod(it) }
        for (method in methods) {
            val desc = "$tag.${method.name}(${method.parameterTypes.joinToString { it.simpleName }})"
            val ok = hookOnce(method, object : XC_MethodReplacement() {
                override fun replaceHookedMethod(param: MethodHookParam): Any? {
                    val certs = SSLUtils.findCertChain(param.args)
                    return SSLUtils.bypassTrustCheckResult(method.returnType, certs)
                }
            })
            if (ok) {
                count++
                LogUtils.debug("✓ Hook: $desc")
            } else if (!HookRegistry.isHooked(method)) {
                LogUtils.debug("✗ Hook failed: $desc")
            }
        }
        return count
    }

    companion object {
        private val hookedClientClasses = HashSet<Class<*>>()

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

        fun hookOnce(method: Member, callback: XC_MethodHook): Boolean {
            return HookRegistry.hookMethodOnce(method, callback)
        }

        /**
         * 对 WebViewClient 实例所在的具体类及其父类链中的 onReceivedSslError 做一次性去重 hook。
         * 可覆盖 App 自定义的、类名已被混淆的子类（通过构造函数回调拿到真实 javaClass）。
         */
        fun hookClientClassHierarchy(clazz: Class<*>): Boolean {
            synchronized(hookedClientClasses) {
                if (clazz in hookedClientClasses) return true
                var c: Class<*>? = clazz
                var total = 0
                while (c != null && c.name != "java.lang.Object") {
                    for (method in c.declaredMethods) {
                        if (method.name != "onReceivedSslError" || method.returnType != Void.TYPE) continue
                        if (method.parameterTypes.size != 3 || method.parameterTypes[1].simpleName != "SslErrorHandler") continue
                        if (java.lang.reflect.Modifier.isAbstract(method.modifiers) || method.isSynthetic) continue
                        val ok = hookOnce(method, object : XC_MethodReplacement() {
                            override fun replaceHookedMethod(param: MethodHookParam): Any? {
                                SSLUtils.proceedSslHandler(param.args.getOrNull(1))
                                return null
                            }
                        })
                        if (ok || HookRegistry.isHooked(method)) total++
                    }
                    c = c.superclass
                }
                hookedClientClasses.add(clazz)
                LogUtils.debug("✓ WebViewClient ssl hook (${clazz.name}): $total methods")
                return total > 0
            }
        }
    }

    abstract fun initHook(lpparam: LoadPackageParam)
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
            LogUtils.debug("hookMethod error $name: ${e.message}")
            false
        }
    }

    @Synchronized
    fun isHooked(member: Member): Boolean = hooked.contains(member)
}

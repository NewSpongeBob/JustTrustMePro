package just.trust.me.pro

import android.app.Application
import android.os.Build
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import just.trust.me.pro.hook.ConscryptHook
import just.trust.me.pro.hook.DeferredHooks
import just.trust.me.pro.hook.Hook
import just.trust.me.pro.hook.JsseHook
import just.trust.me.pro.hook.NetworkSecurityHook
import just.trust.me.pro.hook.OkHttpHook
import just.trust.me.pro.hook.ThirdPartyHook
import just.trust.me.pro.hook.WebViewHook
import just.trust.me.pro.util.Logger

class JustTrustMeModule : IXposedHookLoadPackage {
    private val deferredHooks = DeferredHooks()

    override fun handleLoadPackage(lpparam: LoadPackageParam) {
        // 不注入 system_server：Android 14+ 系统框架内直接替换 TrustManager 风险高且无必要
        if (lpparam.packageName == "android") {
            Logger.debug("skip package android")
            return
        }
        Logger.info("Loading hooks for ${lpparam.packageName} (SDK ${Build.VERSION.SDK_INT})")
        deferredHooks.bindClassLoader(lpparam.classLoader)

        HOOKS.forEach { hook ->
            try {
                hook.install(lpparam)
            } catch (e: Throwable) {
                Logger.warn("Failed init ${hook.javaClass.simpleName}: ${e.message}")
            }
        }

        registerDeferredTargets(lpparam.classLoader)
        watchApplicationClassLoader()
        deferredHooks.schedule()
    }

    /**
     * 登记需要延迟解析的目标类：App 的 split APK / 插件 ClassLoader 可能在
     * Application 创建后才完整，已加载的类立即 hook，未加载的随重试补齐。
     */
    private fun registerDeferredTargets(classLoader: ClassLoader) {
        deferredHooks.register(OkHttpHook.TARGET_CLASSES) { name, clazz ->
            OkHttpHook.hookClassByName(name, clazz)
        }
        deferredHooks.register(ThirdPartyHook.TARGET_CLASSES) { name, clazz ->
            ThirdPartyHook.hookClassByName(name, clazz)
        }
        if (Hook.findClassOrNull(WebViewHook.X5_CLIENT_CLASS, classLoader) == null) {
            deferredHooks.register(WebViewHook.X5_CLIENT_CLASS) { WebViewHook.hookX5Client(it) }
        }
    }

    private fun watchApplicationClassLoader() {
        // App 的 split apk / 插件 ClassLoader 通常在 Application 创建后才完整就绪
        for (method in Application::class.java.declaredMethods) {
            if (method.name == "attach" && method.parameterTypes.size == 1) {
                Hook.hookOnce(method, object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val context = param.args.firstOrNull()
                        val cl = try {
                            context?.javaClass?.getMethod("getClassLoader")?.invoke(context) as? ClassLoader
                        } catch (_: Throwable) {
                            null
                        }
                        deferredHooks.bindClassLoader(cl ?: param.thisObject.javaClass.classLoader)
                        deferredHooks.schedule()
                    }
                })
                break
            }
        }
    }

    private companion object {
        val HOOKS: List<Hook> = listOf(
            JsseHook,
            ConscryptHook,
            OkHttpHook,
            WebViewHook,
            NetworkSecurityHook,
            ThirdPartyHook,
        )
    }
}

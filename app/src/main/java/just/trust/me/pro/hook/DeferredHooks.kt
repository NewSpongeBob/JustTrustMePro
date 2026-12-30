package just.trust.me.pro.hook

import android.os.Handler
import android.os.Looper
import just.trust.me.pro.util.Logger
import java.util.concurrent.ConcurrentHashMap

/**
 * 延迟 hook 目标管理：目标类尚未被目标 App 的 ClassLoader 加载时先登记，
 * 在 Application 就绪及退避时间点重试解析。
 */
internal class DeferredHooks {
    // 目标类名 -> hook 动作（返回 true 才从待处理集合移除）
    private val targets = ConcurrentHashMap<String, (Class<*>) -> Boolean>()

    @Volatile
    private var classLoader: ClassLoader? = null

    @Volatile
    private var retryScheduled = false

    fun bindClassLoader(cl: ClassLoader?) {
        if (cl != null) classLoader = cl
    }

    fun register(name: String, hook: (Class<*>) -> Boolean) {
        targets[name] = hook
    }

    fun register(names: Collection<String>, hook: (String, Class<*>) -> Boolean) {
        names.forEach { name -> targets[name] = { clazz -> hook(name, clazz) } }
    }

    fun schedule() {
        if (targets.isEmpty()) return
        hookLoadedTargets()
        if (retryScheduled || targets.isEmpty()) return
        val looper = Looper.getMainLooper() ?: return
        retryScheduled = true
        val handler = Handler(looper)
        RETRY_DELAYS.forEachIndexed { index, delay ->
            handler.postDelayed({
                hookLoadedTargets()
                if (index == RETRY_DELAYS.lastIndex) retryScheduled = false
            }, delay)
        }
    }

    private fun hookLoadedTargets() {
        val cl = classLoader ?: return
        for ((name, hook) in targets.entries.toList()) {
            val clazz = Hook.findClassOrNull(name, cl) ?: continue
            try {
                if (hook(clazz)) {
                    targets.remove(name)
                    Logger.info("Deferred class hooked $name (cl=${cl.javaClass.simpleName})")
                }
            } catch (e: Throwable) {
                Logger.warn("Deferred class hook failed $name: ${e.message}")
            }
        }
    }

    private companion object {
        val RETRY_DELAYS = longArrayOf(500L, 1500L, 4000L, 10_000L, 20_000L)
    }
}

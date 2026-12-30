package just.trust.me.pro.util

import android.util.Log

object Logger {
    private const val TAG = "JustTrustMePro"

    fun debug(message: String) {
        Log.d(TAG, message)
    }

    fun info(message: String) {
        Log.i(TAG, message)
    }

    fun warn(message: String) {
        Log.w(TAG, message)
    }

    fun hook(name: String, success: Boolean, error: Throwable? = null) {
        val message = buildString {
            append(if (success) "✓" else "✗")
            append(" Hook: ")
            append(name)
            if (!success && error != null) {
                append(" - Error: ")
                append(error.message)
            }
        }
        if (success) debug(message) else warn(message)
    }
}

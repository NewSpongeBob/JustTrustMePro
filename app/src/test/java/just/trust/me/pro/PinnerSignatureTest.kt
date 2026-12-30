@file:Suppress("UNUSED_PARAMETER")

package just.trust.me.pro

import just.trust.me.pro.tls.PinnerSignature
import just.trust.me.pro.tls.PinnerSignature.Bypass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.Certificate
import java.security.cert.X509Certificate

class PinnerSignatureTest {
    /** 模拟 R8 重命名后的 OkHttp 4/5 CertificatePinner：类名、字段名、方法名都不可依赖。 */
    @Suppress("unused")
    private class RenamedPinner {
        private val pins: Set<Any> = emptySet()

        fun a(host: String, chain: List<Certificate>) {}
        fun b(host: String, fn: () -> List<X509Certificate>) {}
        fun c(host: String, peer: Array<Certificate>) {}
        fun d(host: String): List<Any> = emptyList()
        fun e(host: String, other: Any) {}

        companion object {
            @JvmField
            val DEFAULT = RenamedPinner()
        }
    }

    @Suppress("unused")
    private class FactoryPinner {
        private val pins: List<Any> = emptyList()

        fun check(host: String, chain: List<X509Certificate>): Boolean = true

        companion object {
            @JvmStatic
            fun get(): FactoryPinner = FactoryPinner()
        }
    }

    @Suppress("unused")
    private class NoDefaultInstance {
        fun check(host: String, chain: List<Certificate>) {}
    }

    @Suppress("unused")
    private class NoCheckMethod {
        fun find(host: String): List<Any> = emptyList()

        companion object {
            @JvmField
            val DEFAULT = NoCheckMethod()
        }
    }

    @Suppress("unused")
    private class NoPinCollection {
        fun check(host: String, chain: List<Certificate>) {}

        companion object {
            @JvmField
            val DEFAULT = NoPinCollection()
        }
    }

    private abstract class AbstractPinner {
        abstract fun check(host: String, chain: List<Certificate>)

        companion object {
            @JvmField
            val DEFAULT: AbstractPinner? = null
        }
    }

    @Test
    fun detectsRenamedPinnerBySignature() {
        assertTrue(PinnerSignature.isCertificatePinner(RenamedPinner::class.java))
        assertTrue(PinnerSignature.isCertificatePinner(FactoryPinner::class.java))
    }

    @Test
    fun rejectsNonPinnerShapes() {
        assertFalse(PinnerSignature.isCertificatePinner(NoDefaultInstance::class.java))
        assertFalse(PinnerSignature.isCertificatePinner(NoCheckMethod::class.java))
        assertFalse(PinnerSignature.isCertificatePinner(NoPinCollection::class.java))
        assertFalse(PinnerSignature.isCertificatePinner(AbstractPinner::class.java))
        assertFalse(PinnerSignature.isCertificatePinner(Runnable::class.java))
        assertFalse(PinnerSignature.isCertificatePinner(String::class.java))
    }

    @Test
    fun classifiesBypassMethods() {
        val methods = RenamedPinner::class.java.declaredMethods.associateBy { it.name }
        assertEquals(Bypass.SKIP_VOID, PinnerSignature.bypassOf(methods.getValue("a")))
        assertEquals(Bypass.SKIP_VOID, PinnerSignature.bypassOf(methods.getValue("b")))
        assertEquals(Bypass.SKIP_VOID, PinnerSignature.bypassOf(methods.getValue("c")))
        assertEquals(Bypass.EMPTY_LIST, PinnerSignature.bypassOf(methods.getValue("d")))
        assertNull(PinnerSignature.bypassOf(methods.getValue("e")))
    }

    @Test
    fun classifiesBooleanCheckAndSkipsStatic() {
        val check = FactoryPinner::class.java.declaredMethods.first { it.name == "check" }
        assertEquals(Bypass.RETURN_TRUE, PinnerSignature.bypassOf(check))
        val factory = FactoryPinner::class.java.declaredMethods.first { it.name == "get" }
        assertNull(PinnerSignature.bypassOf(factory))
    }
}

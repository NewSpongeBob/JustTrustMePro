package just.trust.me.pro

import just.trust.me.pro.util.SSLUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.X509Certificate

class TrustBypassResultTest {
    @Test
    fun voidReturnIsNull() {
        val result = SSLUtils.bypassTrustCheckResult(Void.TYPE, arrayOf<X509Certificate>())
        assertNull(result)
    }

    @Test
    fun listReturnIsListNotArray() {
        val result = SSLUtils.bypassTrustCheckResult(
            MutableList::class.java,
            arrayOf<X509Certificate>()
        )
        assertTrue(result is List<*>)
        assertFalse(result is Array<*>)
        assertEquals(0, (result as List<*>).size)
    }

    @Test
    @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
    fun javaUtilListMatchesChromiumExpectation() {
        val result = SSLUtils.bypassTrustCheckResult(
            java.util.List::class.java,
            arrayOf<X509Certificate>()
        )
        assertTrue(result is java.util.List<*>)
        (result as java.util.List<*>).size
    }

    @Test
    fun existingCollectionIsCopiedToList() {
        val input = listOf<X509Certificate>()
        val result = SSLUtils.bypassTrustCheckResult(java.util.List::class.java, input)
        assertTrue(result is List<*>)
        assertEquals(0, (result as List<*>).size)
    }

    @Test
    fun arrayReturnKeepsOriginalChainInstance() {
        val input = arrayOf<X509Certificate>()
        val result = SSLUtils.bypassTrustCheckResult(input.javaClass, input)
        assertSame(input, result)
    }

    @Test
    fun findCertChainFindsNonFirstParamOnConscryptSignature() {
        // Android 14 Conscrypt 部分内部方法首参非证书链（例如 SSL 上下文/句柄或 socket）
        val chain = arrayOf<X509Certificate>()
        val args = arrayOf<Any?>("TLSv1.3", 12345L, chain)
        assertSame(chain, SSLUtils.findCertChain(args))
    }

    @Test
    fun trustMethodFilterSkipsNonChainParamAndBooleanReturn() {
        // getTrustedChainForServer 这类无证书链参数的方法不应被替换为返回空列表
        val noChainParam = TrustManagerImplLike::class.java.getDeclaredMethod("getTrustedChainForServer", String::class.java)
        assertFalse(SSLUtils.isSupportedTrustMethod(noChainParam))

        val boolReturn = TrustManagerImplLike::class.java.getDeclaredMethod("verifySomething", Array<X509Certificate>::class.java)
        assertFalse(SSLUtils.isSupportedTrustMethod(boolReturn))

        val okList = TrustManagerImplLike::class.java.getDeclaredMethod("checkServerTrusted", Array<X509Certificate>::class.java, String::class.java)
        assertTrue(SSLUtils.isSupportedTrustMethod(okList))

        val okVoid = TrustManagerImplLike::class.java.getDeclaredMethod("checkServerTrustedVoid", Array<X509Certificate>::class.java, String::class.java)
        assertTrue(SSLUtils.isSupportedTrustMethod(okVoid))
        assertNull(SSLUtils.bypassTrustCheckResult(okVoid.returnType, arrayOf<X509Certificate>()))
    }

    @Test
    fun trustMethodFilterAndResultAgreeOnReturnTypes() {
        for (name in listOf("returnIterable", "returnLinkedList")) {
            val m = TrustManagerImplLike::class.java.declaredMethods.first { it.name == name }
            assertFalse("should reject $name", SSLUtils.isSupportedTrustMethod(m))
        }
        val ok = TrustManagerImplLike::class.java.declaredMethods.first { it.name == "returnList" }
        assertTrue(SSLUtils.isSupportedTrustMethod(ok))
        val res = SSLUtils.bypassTrustCheckResult(ok.returnType, arrayOf<X509Certificate>())
        assertNotNull(res)
        assertTrue(ok.returnType.isInstance(res))
    }

    @Suppress("unused", "UNUSED_PARAMETER")
    private class TrustManagerImplLike {
        fun getTrustedChainForServer(host: String): List<X509Certificate> = emptyList()
        fun verifySomething(chain: Array<X509Certificate>): Boolean = true
        fun checkServerTrusted(chain: Array<X509Certificate>, auth: String): List<X509Certificate> = chain.toList()
        fun checkServerTrustedVoid(chain: Array<X509Certificate>, auth: String) {}
        fun returnIterable(chain: Array<X509Certificate>): Iterable<X509Certificate> = emptyList()
        fun returnLinkedList(chain: Array<X509Certificate>): java.util.LinkedList<X509Certificate> = java.util.LinkedList()
        fun returnList(chain: Array<X509Certificate>): List<X509Certificate> = chain.toList()
    }
}

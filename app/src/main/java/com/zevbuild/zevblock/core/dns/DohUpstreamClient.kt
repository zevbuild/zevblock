package com.zevbuild.zevblock.core.dns

import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume

data class DohQueryResult(
    val responseBytes: ByteArray,
    val providerId: String,
    val providerLabel: String,
    val latencyMs: Long
)

/**
 * Encrypted DNS-over-HTTPS (RFC 8484) upstream resolver using pinned family-safe
 * bootstrap IPs so DoH resolution never triggers a recursive DNS lookup loop
 * while the local VPN TUN interface is active.
 */
object DohUpstreamClient {

    private const val DNS_MESSAGE_MIME = "application/dns-message"
    private val DNS_MESSAGE_MEDIA_TYPE = DNS_MESSAGE_MIME.toMediaType()
    private const val TIMEOUT_MS = 2500L
    private const val CALL_TIMEOUT_MS = 3000L

    const val CLOUDFLARE_FAMILY_HOST = "family.cloudflare-dns.com"
    const val CLOUDFLARE_FAMILY_URL = "https://$CLOUDFLARE_FAMILY_HOST/dns-query"

    const val CLEANBROWSING_HOST = "doh.cleanbrowsing.org"
    const val CLEANBROWSING_URL = "https://$CLEANBROWSING_HOST/doh/adult-filter/"

    private val PINNED_BOOTSTRAP_IPS: Map<String, List<String>> = mapOf(
        CLOUDFLARE_FAMILY_HOST to listOf("1.1.1.3", "1.0.0.3"),
        CLEANBROWSING_HOST to listOf("185.228.168.10", "185.228.169.11")
    )

    /**
     * Custom OkHttp [Dns] resolver returning pinned family-safe bootstrap IPs directly
     * without consulting the system DNS resolver.
     */
    internal val pinnedBootstrapDns: Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            return resolvePinnedBootstrapIps(hostname)
        }
    }

    internal val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .dns(pinnedBootstrapDns)
            .connectTimeout(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            .readTimeout(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            .writeTimeout(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            .callTimeout(CALL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            .retryOnConnectionFailure(false)
            .build()
    }

    /**
     * Optional deterministic transport hook for unit/Robolectric tests.
     */
    @Volatile
    internal var dohTransportOverride: (suspend (url: String, queryWire: ByteArray) -> ByteArray?)? = null

    internal fun resolvePinnedBootstrapIps(hostname: String): List<InetAddress> {
        val cleanHost = hostname.trim().lowercase()
        val pinned = PINNED_BOOTSTRAP_IPS[cleanHost]
            ?: throw UnknownHostException("Unpinned DoH host blocked: $cleanHost")
        return pinned.map { ip -> InetAddress.getByName(ip) }
    }

    fun normalizeProviderId(providerId: String?): String = when (providerId) {
        ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING -> ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING
        else -> ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
    }

    fun endpointForProvider(providerId: String?): String = when (normalizeProviderId(providerId)) {
        ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING -> CLEANBROWSING_URL
        else -> CLOUDFLARE_FAMILY_URL
    }

    fun labelForProvider(providerId: String?): String = when (normalizeProviderId(providerId)) {
        ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING -> "CleanBrowsing Adult DoH"
        else -> "Cloudflare Family DoH (1.1.1.3)"
    }

    /**
     * Sends an RFC 8484 POST query (`application/dns-message`) to the configured
     * family-safe DoH upstream and validates the DNS wire response.
     *
     * Returns `null` on timeout, transport failure, non-2xx HTTP status, or malformed/mismatched DNS payload.
     */
    suspend fun query(
        queryWire: ByteArray,
        expectedQuery: ParsedDnsQuery,
        providerId: String = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
    ): DohQueryResult? {
        if (queryWire.size < 12) return null

        val normalizedProvider = normalizeProviderId(providerId)
        val url = endpointForProvider(normalizedProvider)
        val startNs = System.nanoTime()

        val responseBytes = try {
            val override = dohTransportOverride
            if (override != null) {
                override.invoke(url, queryWire)
            } else {
                executeRfc8484Post(url, queryWire)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            null
        } ?: return null

        if (!DnsPacketParser.validateDnsResponse(responseBytes, expectedQuery)) {
            return null
        }

        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        return DohQueryResult(
            responseBytes = responseBytes,
            providerId = normalizedProvider,
            providerLabel = labelForProvider(normalizedProvider),
            latencyMs = elapsedMs
        )
    }

    internal fun buildRfc8484PostRequest(url: String, queryWire: ByteArray): Request {
        return Request.Builder()
            .url(url)
            .header("Accept", DNS_MESSAGE_MIME)
            .post(queryWire.toRequestBody(DNS_MESSAGE_MEDIA_TYPE))
            .build()
    }

    private suspend fun executeRfc8484Post(url: String, queryWire: ByteArray): ByteArray? {
        val request = buildRfc8484PostRequest(url, queryWire)
        val call = httpClient.newCall(request)
        return suspendCancellableCoroutine { cont ->
            cont.invokeOnCancellation {
                call.cancel()
            }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) cont.resume(null)
                }

                override fun onResponse(call: Call, response: Response) {
                    response.use { resp ->
                        if (!resp.isSuccessful) {
                            if (cont.isActive) cont.resume(null)
                            return
                        }
                        val bytes = try {
                            resp.body?.bytes()
                        } catch (_: Exception) {
                            null
                        }
                        if (cont.isActive) cont.resume(bytes)
                    }
                }
            })
        }
    }

    internal fun resetForTest() {
        dohTransportOverride = null
    }
}

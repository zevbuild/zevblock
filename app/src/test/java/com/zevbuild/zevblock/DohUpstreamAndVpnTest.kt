package com.zevbuild.zevblock

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.diagnostics.LogLevel
import com.zevbuild.zevblock.core.dns.DnsPacketBuilder
import com.zevbuild.zevblock.core.dns.DnsQuestion
import com.zevbuild.zevblock.core.dns.DnsRecordType
import com.zevbuild.zevblock.core.dns.DohUpstreamClient
import com.zevbuild.zevblock.core.dns.ParsedDnsQuery
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService
import kotlinx.coroutines.test.runTest
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.net.UnknownHostException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DohUpstreamAndVpnTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.getSharedPreferences(ZevBlockPreferences.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
        AppLogger.init(context)
        AppLogger.clear()
        DohUpstreamClient.resetForTest()
        DnsBlockerVpnService.isDohEnabled = true
        DnsBlockerVpnService.dohProviderId = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
    }

    @After
    fun tearDown() {
        DohUpstreamClient.resetForTest()
        DnsBlockerVpnService.isDohEnabled = true
        DnsBlockerVpnService.dohProviderId = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
    }

    @Test
    fun dohClient_pinnedBootstrapIps_resolveWithoutSystemDnsAndBlockUnpinnedHosts() {
        val cloudflareIps = DohUpstreamClient.pinnedBootstrapDns
            .lookup(DohUpstreamClient.CLOUDFLARE_FAMILY_HOST)
            .map { it.hostAddress }
        assertEquals(listOf("1.1.1.3", "1.0.0.3"), cloudflareIps)

        val cleanBrowsingIps = DohUpstreamClient.pinnedBootstrapDns
            .lookup(DohUpstreamClient.CLEANBROWSING_HOST)
            .map { it.hostAddress }
        assertEquals(listOf("185.228.168.10", "185.228.169.11"), cleanBrowsingIps)

        var threwUnknownHost = false
        try {
            DohUpstreamClient.pinnedBootstrapDns.lookup("unpinned.example.com")
        } catch (_: UnknownHostException) {
            threwUnknownHost = true
        }
        assertTrue("Unpinned DoH host must fail closed with UnknownHostException", threwUnknownHost)
    }

    @Test
    fun dohClient_buildsRfc8484PostRequestWithDnsMessageHeadersAndWireBody() {
        val query = buildDnsQuery(id = 0x1234, domain = "wikipedia.org")
        val request = DohUpstreamClient.buildRfc8484PostRequest(
            url = DohUpstreamClient.CLOUDFLARE_FAMILY_URL,
            queryWire = query.rawQueryBytes
        )

        assertEquals("POST", request.method)
        assertEquals(DohUpstreamClient.CLOUDFLARE_FAMILY_URL, request.url.toString())
        assertEquals("application/dns-message", request.header("Accept"))
        val body = request.body
        assertNotNull(body)
        assertEquals("application/dns-message", body!!.contentType()?.toString()?.substringBefore(";"))

        val buffer = Buffer()
        body.writeTo(buffer)
        assertArrayEquals(query.rawQueryBytes, buffer.readByteArray())
    }

    @Test
    fun dohClient_queryReturnsValidatedResponseAndRejectsMismatchedResponses() = runTest {
        val query = buildDnsQuery(id = 0x4321, domain = "example.org")
        val validAnswer = DnsPacketBuilder.buildAResponse(query, "93.184.216.34", ttl = 120)

        var capturedUrl: String? = null
        var capturedWire: ByteArray? = null
        DohUpstreamClient.dohTransportOverride = { url, wire ->
            capturedUrl = url
            capturedWire = wire
            validAnswer
        }

        val result = DohUpstreamClient.query(
            queryWire = query.rawQueryBytes,
            expectedQuery = query,
            providerId = ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING
        )

        assertNotNull(result)
        assertEquals(DohUpstreamClient.CLEANBROWSING_URL, capturedUrl)
        assertArrayEquals(query.rawQueryBytes, capturedWire)
        assertArrayEquals(validAnswer, result!!.responseBytes)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING, result.providerId)
        assertEquals("CleanBrowsing Adult DoH", result.providerLabel)

        // Mismatched transaction ID must be rejected
        val wrongQuery = buildDnsQuery(id = 0x9999, domain = "other.org")
        val wrongAnswer = DnsPacketBuilder.buildAResponse(wrongQuery, "93.184.216.34")
        DohUpstreamClient.dohTransportOverride = { _, _ -> wrongAnswer }

        val rejected = DohUpstreamClient.query(
            queryWire = query.rawQueryBytes,
            expectedQuery = query,
            providerId = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
        )
        assertNull(rejected)

        // Transport exception must return null safely
        DohUpstreamClient.dohTransportOverride = { _, _ -> throw RuntimeException("network down") }
        val failed = DohUpstreamClient.query(
            queryWire = query.rawQueryBytes,
            expectedQuery = query
        )
        assertNull(failed)
    }

    @Test
    fun vpnUpstream_usesDohFirstAndFallsBackToProtectedUdpOnFailureWithoutLoggingDomains() = runTest {
        val query = buildDnsQuery(id = 0x55AA, domain = "secret-test-domain.org")
        val dohAnswer = DnsPacketBuilder.buildAResponse(query, "93.184.216.34")
        val udpAnswer = DnsPacketBuilder.buildAResponse(query, "93.184.216.35")

        // 1. DoH succeeds -> UDP fallback is NOT invoked
        DnsBlockerVpnService.isDohEnabled = true
        DnsBlockerVpnService.dohProviderId = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY
        DohUpstreamClient.dohTransportOverride = { _, _ -> dohAnswer }

        var udpCalled = false
        val dohResolution = DnsBlockerVpnService.resolveUpstreamDnsWithFallback(
            dnsQuery = query,
            upstreamServers = listOf(DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1),
            udpLookup = {
                udpCalled = true
                udpAnswer to DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1
            }
        )

        assertNotNull(dohResolution)
        assertFalse("UDP fallback should not run when DoH succeeds", udpCalled)
        assertEquals("DoH", dohResolution!!.sourceTag)
        assertEquals("Cloudflare Family DoH (1.1.1.3)", dohResolution.resolverLabel)
        assertArrayEquals(dohAnswer, dohResolution.responseBytes)
        assertEquals("Cloudflare Family DoH (1.1.1.3)", DnsBlockerVpnService.activeUpstreamLabel.value)

        // 2. DoH fails -> falls back to UDP 53 and logs privacy-safe warning (zero raw domains)
        AppLogger.clear()
        DohUpstreamClient.dohTransportOverride = { _, _ -> null }
        udpCalled = false

        val fallbackResolution = DnsBlockerVpnService.resolveUpstreamDnsWithFallback(
            dnsQuery = query,
            upstreamServers = listOf(DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1),
            udpLookup = {
                udpCalled = true
                udpAnswer to DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1
            }
        )

        assertNotNull(fallbackResolution)
        assertTrue("UDP fallback must run when DoH returns null", udpCalled)
        assertEquals(DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1, fallbackResolution!!.sourceTag)
        assertArrayEquals(udpAnswer, fallbackResolution.responseBytes)

        AppLogger.flush()
        val dnsWarnings = AppLogger.entries.value.filter {
            it.category == LogCategory.DNS && it.level == LogLevel.WARN
        }
        assertTrue("Expected a DNS warning log when DoH falls back to UDP 53", dnsWarnings.isNotEmpty())
        assertTrue(
            "Warning log must never contain raw queried domains",
            dnsWarnings.none { it.message.contains("secret-test-domain.org", ignoreCase = true) }
        )

        // 3. DoH disabled -> skips DoH completely and goes straight to UDP 53
        DnsBlockerVpnService.isDohEnabled = false
        var dohInvokedWhenDisabled = false
        DohUpstreamClient.dohTransportOverride = { _, _ ->
            dohInvokedWhenDisabled = true
            dohAnswer
        }
        val udpOnlyResolution = DnsBlockerVpnService.resolveUpstreamDnsWithFallback(
            dnsQuery = query,
            upstreamServers = listOf(DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1),
            udpLookup = { udpAnswer to DnsBlockerVpnService.UPSTREAM_DNS_CLOUDFLARE_IPV4_1 }
        )
        assertFalse(dohInvokedWhenDisabled)
        assertNotNull(udpOnlyResolution)
        assertArrayEquals(udpAnswer, udpOnlyResolution!!.responseBytes)
    }

    @Test
    fun preferences_dohEnabledAndProviderSyncWithVpnService() {
        val prefs = ZevBlockPreferences(context)
        assertTrue(prefs.dohEnabled.value)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY, prefs.dohProviderId.value)
        assertTrue(DnsBlockerVpnService.isDohEnabled)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY, DnsBlockerVpnService.dohProviderId)

        prefs.setDohEnabled(false)
        prefs.setDohProviderId(ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING)
        assertFalse(prefs.dohEnabled.value)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING, prefs.dohProviderId.value)
        assertFalse(DnsBlockerVpnService.isDohEnabled)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLEANBROWSING, DnsBlockerVpnService.dohProviderId)

        // Unknown provider normalizes to Cloudflare Family
        prefs.setDohProviderId("invalid_provider")
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY, prefs.dohProviderId.value)
        assertEquals(ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY, DnsBlockerVpnService.dohProviderId)

        // Re-creating preferences restores persisted DoH state to DnsBlockerVpnService
        DnsBlockerVpnService.isDohEnabled = true
        val reloaded = ZevBlockPreferences(context)
        assertFalse(reloaded.dohEnabled.value)
        assertFalse(DnsBlockerVpnService.isDohEnabled)
    }

    private fun buildDnsQuery(
        id: Int,
        domain: String,
        qType: Int = DnsRecordType.A
    ): ParsedDnsQuery {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01); out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        val clean = domain.lowercase().trimEnd('.')
        for (label in clean.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType shr 8) and 0xFF); out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01)
        val raw = out.toByteArray()
        return ParsedDnsQuery(
            id = id,
            isRecursionDesired = true,
            question = DnsQuestion(name = clean, qType = qType, qClass = 1),
            rawQueryBytes = raw,
            questionEndOffset = raw.size
        )
    }
}

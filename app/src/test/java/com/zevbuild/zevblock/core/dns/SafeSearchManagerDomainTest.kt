package com.zevbuild.zevblock.core.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SafeSearchManagerDomainTest {
    private val manager = SafeSearchManager()

    @Test
    fun recognizesGoogleSearchDomains() {
        assertTrue(manager.isGoogleSearchDomain("google.com"))
        assertTrue(manager.isGoogleSearchDomain("www.google.com"))
        assertTrue(manager.isGoogleSearchDomain("google.co.uk"))
        assertTrue(manager.isGoogleSearchDomain("www.google.co.uk"))
        assertTrue(manager.isGoogleSearchDomain("google.ca"))
    }

    @Test
    fun recognizesInternationalGoogleDomains() {
        assertTrue(manager.isGoogleSearchDomain("google.co.in"))
        assertTrue(manager.isGoogleSearchDomain("www.google.co.in"))
        assertTrue(manager.isGoogleSearchDomain("google.com.au"))
        assertTrue(manager.isGoogleSearchDomain("www.google.com.br"))
        assertTrue(manager.isGoogleSearchDomain("google.de"))
        assertTrue(manager.isGoogleSearchDomain("google.fr"))
        assertTrue(manager.isGoogleSearchDomain("google.co.jp"))
    }

    @Test
    fun rejectsUnrelatedDomainsWithGooglePrefix() {
        assertFalse(manager.isGoogleSearchDomain("google.example.org"))
        assertFalse(manager.isGoogleSearchDomain("google.com.evil.test"))
        assertFalse(manager.isGoogleSearchDomain("www.google.com.evil.test"))
        assertFalse(manager.isGoogleSearchDomain("googleapis.com"))
        assertFalse(manager.isGoogleSearchDomain("notgoogle.com"))
    }

    @Test
    fun rejectsGoogleServiceSubdomains() {
        assertFalse(manager.isGoogleSearchDomain("apis.google.com"))
        assertFalse(manager.isGoogleSearchDomain("accounts.google.com"))
        assertFalse(manager.isGoogleSearchDomain("drive.google.com"))
        assertFalse(manager.isGoogleSearchDomain("mail.google.com"))
        assertFalse(manager.isGoogleSearchDomain("photos.google.com"))
        assertFalse(manager.isGoogleSearchDomain("docs.google.com"))
    }

    @Test
    fun rejectsMalformedAndEdgeCaseDomains() {
        assertFalse(manager.isGoogleSearchDomain(""))
        assertFalse(manager.isGoogleSearchDomain("."))
        assertFalse(manager.isGoogleSearchDomain("google"))
        assertFalse(manager.isGoogleSearchDomain("www"))
        assertFalse(manager.isGoogleSearchDomain("com"))
        assertFalse(manager.isGoogleSearchDomain("google.net"))
        assertFalse(manager.isGoogleSearchDomain("google.org"))
        assertFalse(manager.isGoogleSearchDomain("google..com"))
    }

    @Test
    fun acceptsTrailingDotAndMixedCase() {
        assertTrue(manager.isGoogleSearchDomain("WWW.Google.Co.UK."))
        assertTrue(manager.isGoogleSearchDomain("WWW.GOOGLE.COM."))
    }

    @Test
    fun recognizesExpandedGoogleYoutubeDuckYahooBraveQwantDomains() {
        // Google search subdomains
        assertTrue(manager.isGoogleSearchDomain("images.google.com"))
        assertTrue(manager.isGoogleSearchDomain("images.google.co.uk"))
        assertTrue(manager.isGoogleSearchDomain("encrypted.google.com"))
        assertTrue(manager.isGoogleSearchDomain("m.google.com"))

        // YouTube
        assertTrue(manager.isYouTubeDomain("youtu.be"))
        assertTrue(manager.isYouTubeDomain("www.youtu.be"))
        assertTrue(manager.isYouTubeDomain("music.youtube.com"))
        assertTrue(manager.isYouTubeDomain("www.youtube-nocookie.com"))
        assertTrue(manager.isYouTubeDomain("m.youtube-nocookie.com"))

        // DuckDuckGo
        assertTrue(manager.isDuckDuckGoDomain("duck.com"))
        assertTrue(manager.isDuckDuckGoDomain("www.duck.com"))
        assertTrue(manager.isDuckDuckGoDomain("html.duckduckgo.com"))
        assertTrue(manager.isDuckDuckGoDomain("lite.duckduckgo.com"))
        assertFalse(manager.isDuckDuckGoDomain("safe.duckduckgo.com"))

        // Yahoo regional & media search hosts
        assertTrue(manager.isYahooSearchDomain("uk.search.yahoo.com"))
        assertTrue(manager.isYahooSearchDomain("in.search.yahoo.com"))
        assertTrue(manager.isYahooSearchDomain("images.search.yahoo.com"))
        assertTrue(manager.isYahooSearchDomain("video.search.yahoo.com"))
        assertTrue(manager.isYahooSearchDomain("search.yahoo.co.uk"))
        assertFalse(manager.isYahooSearchDomain("safe.search.yahoo.com"))
        assertFalse(manager.isYahooSearchDomain("mail.yahoo.com"))

        // Brave & Qwant
        assertTrue(manager.isBraveSearchDomain("search.brave.com"))
        assertTrue(manager.isQwantDomain("qwant.com"))
        assertTrue(manager.isQwantDomain("www.qwant.com"))
        assertTrue(manager.isQwantDomain("lite.qwant.com"))
    }

    @Test
    fun rewriteDns_neverLeaksAaaaHttpsOrSvcbUpstreamAndIncludesARecords() {
        val engines = listOf(
            "www.google.com",
            "images.google.com",
            "youtu.be",
            "music.youtube.com",
            "www.bing.com",
            "duckduckgo.com",
            "duck.com",
            "uk.search.yahoo.com",
            "search.brave.com",
            "www.qwant.com"
        )

        for (host in engines) {
            // AAAA must never return null (no upstream IPv6 leak)
            val aaaaResp = manager.rewriteDns(buildQuery(host, DnsRecordType.AAAA))
            assertNotNull("AAAA must be intercepted for $host", aaaaResp)

            // HTTPS (65) and SVCB (64) must return NODATA, never null
            val httpsResp = manager.rewriteDns(buildQuery(host, 65))
            assertNotNull("HTTPS query must be intercepted for $host", httpsResp)
            assertEquals(0, anCount(httpsResp!!))
            assertEquals(DnsRCode.NO_ERROR, rCode(httpsResp))

            val svcbResp = manager.rewriteDns(buildQuery(host, 64))
            assertNotNull("SVCB query must be intercepted for $host", svcbResp)
            assertEquals(0, anCount(svcbResp!!))
            assertEquals(DnsRCode.NO_ERROR, rCode(svcbResp))
        }

        // DuckDuckGo A query must return CNAME + A (ANCOUNT=2)
        val ddgA = manager.rewriteDns(buildQuery("duck.com", DnsRecordType.A))!!
        assertEquals(2, anCount(ddgA))
        assertEquals(SafeSearchManager.DUCKDUCKGO_SAFE_IPV4, DnsPacketParser.extractFirstAddressRecord(ddgA, DnsRecordType.A)?.ip)

        // Yahoo/Brave/Qwant A with cached VIP returns CNAME + A (ANCOUNT=2), not CNAME-only
        manager.cacheResolvedVip(SafeSearchManager.YAHOO_SAFE_CNAME, ipv4 = "98.137.11.163", ipv6 = "2001:4998:44:3507::8000")
        val yahooA = manager.rewriteDns(buildQuery("uk.search.yahoo.com", DnsRecordType.A))!!
        assertEquals(2, anCount(yahooA))
        assertEquals("98.137.11.163", DnsPacketParser.extractFirstAddressRecord(yahooA, DnsRecordType.A)?.ip)

        val yahooAaaa = manager.rewriteDns(buildQuery("uk.search.yahoo.com", DnsRecordType.AAAA))!!
        assertEquals(2, anCount(yahooAaaa))

        // Uncached Brave A returns NODATA (not bare CNAME-only) and uncached AAAA returns NODATA
        val braveA = manager.rewriteDns(buildQuery("search.brave.com", DnsRecordType.A))!!
        assertEquals(0, anCount(braveA))
        val braveAaaa = manager.rewriteDns(buildQuery("search.brave.com", DnsRecordType.AAAA))!!
        assertEquals(0, anCount(braveAaaa))

        // Non-search domain still returns null
        assertNull(manager.rewriteDns(buildQuery("wikipedia.org", DnsRecordType.A)))
    }

    private fun anCount(packet: ByteArray): Int {
        return ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
    }

    private fun rCode(packet: ByteArray): Int {
        return packet[3].toInt() and 0x0F
    }

    private fun buildQuery(domain: String, qType: Int): ParsedDnsQuery {
        val out = ByteArrayOutputStream()
        out.write(0x12); out.write(0x34)
        out.write(0x01); out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (part in domain.split('.')) {
            val b = part.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        out.write((qType shr 8) and 0xFF); out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01)
        val raw = out.toByteArray()
        return DnsPacketParser.parseDnsQuery(raw)!!
    }
}

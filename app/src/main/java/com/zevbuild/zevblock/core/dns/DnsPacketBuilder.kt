package com.zevbuild.zevblock.core.dns

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Builds synthesized DNS response messages (A, AAAA, CNAME, NXDOMAIN)
 * and wraps them back into raw IPv4/IPv6 UDP network packets.
 */
object DnsPacketBuilder {

    private const val DEFAULT_TTL = 300 // 5 minutes
    private val fragmentIdGenerator = java.util.concurrent.atomic.AtomicInteger(1)

    /**
     * Builds a synthesized DNS A record response.
     */
    fun buildAResponse(query: ParsedDnsQuery, ipv4Address: String, ttl: Int = DEFAULT_TTL): ByteArray {
        val ipBytes = InetAddress.getByName(ipv4Address).address
        return buildDnsAnswer(
            query = query,
            recordType = DnsRecordType.A,
            ttl = ttl,
            rData = ipBytes
        )
    }

    /**
     * Builds a synthesized DNS AAAA record response.
     */
    fun buildAaaaResponse(query: ParsedDnsQuery, ipv6Address: String, ttl: Int = DEFAULT_TTL): ByteArray {
        val ipBytes = InetAddress.getByName(ipv6Address).address
        return buildDnsAnswer(
            query = query,
            recordType = DnsRecordType.AAAA,
            ttl = ttl,
            rData = ipBytes
        )
    }

    /**
     * Builds a synthesized DNS CNAME record response.
     */
    fun buildCnameResponse(query: ParsedDnsQuery, cnameTarget: String, ttl: Int = DEFAULT_TTL): ByteArray {
        val targetEncoded = encodeDomainName(cnameTarget)
        return buildDnsAnswer(
            query = query,
            recordType = DnsRecordType.CNAME,
            ttl = ttl,
            rData = targetEncoded
        )
    }

    /**
     * Builds a synthesized DNS CNAME + A record response (2 Answer RRs) so stub resolvers
     * immediately receive the resolved IPv4 address alongside the canonical SafeSearch name.
     */
    fun buildCnameWithAResponse(
        query: ParsedDnsQuery,
        cnameTarget: String,
        ipv4Address: String,
        ttl: Int = DEFAULT_TTL
    ): ByteArray {
        val ipBytes = InetAddress.getByName(ipv4Address).address
        return buildCnamePlusAddressResponse(query, cnameTarget, DnsRecordType.A, ipBytes, ttl)
    }

    /**
     * Builds a synthesized DNS CNAME + AAAA record response (2 Answer RRs).
     */
    fun buildCnameWithAaaaResponse(
        query: ParsedDnsQuery,
        cnameTarget: String,
        ipv6Address: String,
        ttl: Int = DEFAULT_TTL
    ): ByteArray {
        val ipBytes = InetAddress.getByName(ipv6Address).address
        return buildCnamePlusAddressResponse(query, cnameTarget, DnsRecordType.AAAA, ipBytes, ttl)
    }

    /**
     * Builds a sinkhole response: 0.0.0.0 for A, :: for AAAA, NODATA for other types, or NXDOMAIN.
     */
    fun buildSinkholeResponse(
        query: ParsedDnsQuery,
        blockedIp: String = "0.0.0.0",
        isNxDomain: Boolean = false
    ): ByteArray {
        if (isNxDomain) {
            return buildNxDomainResponse(query)
        }

        return when (query.question.qType) {
            DnsRecordType.A -> buildAResponse(query, blockedIp, ttl = 60)
            DnsRecordType.AAAA -> buildAaaaResponse(query, "::", ttl = 60)
            else -> buildNoDataResponse(query)
        }
    }

    /**
     * Builds a NOERROR (RCODE = 0) NODATA (ANCOUNT = 0) response.
     */
    fun buildNoDataResponse(query: ParsedDnsQuery): ByteArray {
        return buildEmptyResponse(query = query, flagsHighBase = 0x84, flagsLow = 0x80)
    }

    /**
     * Builds a SERVFAIL (RCODE = 2) response when all upstream resolvers fail or time out.
     */
    fun buildServFailResponse(query: ParsedDnsQuery): ByteArray {
        return buildEmptyResponse(query = query, flagsHighBase = 0x80, flagsLow = 0x82)
    }

    /**
     * Builds an NXDOMAIN (RCODE = 3) response.
     */
    fun buildNxDomainResponse(query: ParsedDnsQuery): ByteArray {
        // QR=1 (Response), AA=1, RA=1, RD copied, RCODE=3 (NXDOMAIN)
        return buildEmptyResponse(query = query, flagsHighBase = 0x84, flagsLow = 0x83)
    }

    private fun buildEmptyResponse(
        query: ParsedDnsQuery,
        flagsHighBase: Int,
        flagsLow: Int
    ): ByteArray {
        val out = ByteArrayOutputStream()

        out.write((query.id shr 8) and 0xFF)
        out.write(query.id and 0xFF)

        val flagRd = if (query.isRecursionDesired) 0x01 else 0x00
        out.write(flagsHighBase or flagRd)
        out.write(flagsLow)

        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        val questionLen = (query.questionEndOffset - 12).coerceAtLeast(0)
        if (questionLen > 0 && query.rawQueryBytes.size >= query.questionEndOffset) {
            out.write(query.rawQueryBytes, 12, questionLen)
        }

        return out.toByteArray()
    }

    /**
     * Constructs a full DNS answer packet containing 1 Question and 1 Answer Resource Record.
     */
    private fun buildDnsAnswer(
        query: ParsedDnsQuery,
        recordType: Int,
        ttl: Int,
        rData: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()

        // 1. Transaction ID
        out.write((query.id shr 8) and 0xFF)
        out.write(query.id and 0xFF)

        // 2. Flags: QR=1, AA=1, RA=1, RD copied, RCODE=0 (No Error)
        val flagRd = if (query.isRecursionDesired) 0x01 else 0x00
        val flagsHigh = 0x84 or flagRd
        val flagsLow = 0x80 // RA=1, RCODE=0
        out.write(flagsHigh)
        out.write(flagsLow)

        // 3. QDCOUNT = 1, ANCOUNT = 1, NSCOUNT = 0, ARCOUNT = 0
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x01) // ANCOUNT = 1
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        // 4. Question Section (copy from original query)
        val questionBytesLength = (query.questionEndOffset - 12).coerceAtLeast(0)
        if (questionBytesLength > 0 && query.rawQueryBytes.size >= query.questionEndOffset) {
            out.write(query.rawQueryBytes, 12, questionBytesLength)
        }

        // 5. Answer Section
        // Name: Pointer 0xC00C pointing to the question name offset in header
        out.write(0xC0)
        out.write(0x0C)

        // Type (2 bytes)
        out.write((recordType shr 8) and 0xFF)
        out.write(recordType and 0xFF)

        // Class: IN (0x0001)
        out.write(0x00)
        out.write(0x01)

        // TTL (4 bytes)
        out.write((ttl shr 24) and 0xFF)
        out.write((ttl shr 16) and 0xFF)
        out.write((ttl shr 8) and 0xFF)
        out.write(ttl and 0xFF)

        // RDLENGTH (2 bytes)
        out.write((rData.size shr 8) and 0xFF)
        out.write(rData.size and 0xFF)

        // RDATA
        out.write(rData)

        return out.toByteArray()
    }

    private fun buildCnamePlusAddressResponse(
        query: ParsedDnsQuery,
        cnameTarget: String,
        addressRecordType: Int,
        addressBytes: ByteArray,
        ttl: Int
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val cnameEncoded = encodeDomainName(cnameTarget)

        // 1. Transaction ID
        out.write((query.id shr 8) and 0xFF)
        out.write(query.id and 0xFF)

        // 2. Flags: QR=1, AA=1, RA=1, RD copied, RCODE=0 (No Error)
        val flagRd = if (query.isRecursionDesired) 0x01 else 0x00
        out.write(0x84 or flagRd)
        out.write(0x80)

        // 3. QDCOUNT = 1, ANCOUNT = 2, NSCOUNT = 0, ARCOUNT = 0
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x02)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)

        // 4. Question Section
        val questionBytesLength = (query.questionEndOffset - 12).coerceAtLeast(0)
        if (questionBytesLength > 0 && query.rawQueryBytes.size >= query.questionEndOffset) {
            out.write(query.rawQueryBytes, 12, questionBytesLength)
        }

        // 5. Answer 1: CNAME (Name = pointer 0xC00C to Question QNAME)
        out.write(0xC0); out.write(0x0C)
        out.write((DnsRecordType.CNAME shr 8) and 0xFF); out.write(DnsRecordType.CNAME and 0xFF)
        out.write(0x00); out.write(0x01) // IN
        out.write((ttl shr 24) and 0xFF); out.write((ttl shr 16) and 0xFF)
        out.write((ttl shr 8) and 0xFF); out.write(ttl and 0xFF)
        out.write((cnameEncoded.size shr 8) and 0xFF); out.write(cnameEncoded.size and 0xFF)
        val cnameRdataOffset = out.size()
        out.write(cnameEncoded)

        // 6. Answer 2: A/AAAA for cnameTarget
        if (cnameRdataOffset <= 0x3FFF) {
            val ptr = 0xC000 or cnameRdataOffset
            out.write((ptr shr 8) and 0xFF)
            out.write(ptr and 0xFF)
        } else {
            out.write(cnameEncoded)
        }
        out.write((addressRecordType shr 8) and 0xFF); out.write(addressRecordType and 0xFF)
        out.write(0x00); out.write(0x01) // IN
        out.write((ttl shr 24) and 0xFF); out.write((ttl shr 16) and 0xFF)
        out.write((ttl shr 8) and 0xFF); out.write(ttl and 0xFF)
        out.write((addressBytes.size shr 8) and 0xFF); out.write(addressBytes.size and 0xFF)
        out.write(addressBytes)

        return out.toByteArray()
    }

    /**
     * Encodes a domain name string into RFC 1035 label format.
     */
    private fun encodeDomainName(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        val parts = domain.trim().trimEnd('.').split('.')
        for (part in parts) {
            val bytes = part.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0) // Root null terminator
        return out.toByteArray()
    }

    /**
     * Wraps a DNS response payload into one or more IP/UDP packets bounded by [mtu]
     * (fragmenting large EDNS0 responses so the TUN interface never drops them with EMSGSIZE).
     */
    fun wrapDnsResponsePacketsInUdpIp(
        incomingPacket: IpUdpPacket,
        dnsResponsePayload: ByteArray,
        mtu: Int = 1500
    ): List<ByteArray> {
        val fullPacket = wrapDnsResponseInUdpIp(incomingPacket, dnsResponsePayload)
        if (fullPacket.size <= mtu || mtu < 128) {
            return listOf(fullPacket)
        }
        return if (incomingPacket.isIpv6) {
            fragmentIpv6Packet(fullPacket, mtu)
        } else {
            fragmentIpv4Packet(fullPacket, mtu)
        }
    }

    private fun fragmentIpv4Packet(fullPacket: ByteArray, mtu: Int): List<ByteArray> {
        val ipHeaderLen = 20
        val totalPayloadLen = fullPacket.size - ipHeaderLen
        if (totalPayloadLen <= 0) return listOf(fullPacket)

        val maxFragPayload = ((mtu - ipHeaderLen) / 8) * 8
        if (maxFragPayload < 8) return listOf(fullPacket)

        val packetId = (fragmentIdGenerator.getAndIncrement() and 0xFFFF).let { if (it == 0) 1 else it }
        val fragments = ArrayList<ByteArray>((totalPayloadLen + maxFragPayload - 1) / maxFragPayload)
        var offset = 0

        while (offset < totalPayloadLen) {
            val chunkLen = minOf(maxFragPayload, totalPayloadLen - offset)
            val moreFragments = offset + chunkLen < totalPayloadLen
            val fragTotalLen = ipHeaderLen + chunkLen
            val fragPacket = ByteArray(fragTotalLen)

            // Copy base 20-byte IPv4 header
            System.arraycopy(fullPacket, 0, fragPacket, 0, ipHeaderLen)
            val bb = ByteBuffer.wrap(fragPacket)
            bb.putShort(2, fragTotalLen.toShort())
            bb.putShort(4, packetId.toShort())
            val flagsAndOffset = (if (moreFragments) 0x2000 else 0x0000) or ((offset / 8) and 0x1FFF)
            bb.putShort(6, flagsAndOffset.toShort())
            bb.putShort(10, 0.toShort())
            val checksum = calculateInternetChecksum(fragPacket, 0, ipHeaderLen)
            bb.putShort(10, checksum.toShort())

            System.arraycopy(fullPacket, ipHeaderLen + offset, fragPacket, ipHeaderLen, chunkLen)
            fragments.add(fragPacket)
            offset += chunkLen
        }

        return fragments
    }

    private fun fragmentIpv6Packet(fullPacket: ByteArray, mtu: Int): List<ByteArray> {
        val ipv6HeaderLen = 40
        val fragExtHeaderLen = 8
        val totalUpperLen = fullPacket.size - ipv6HeaderLen
        if (totalUpperLen <= 0) return listOf(fullPacket)

        val maxFragPayload = ((mtu - ipv6HeaderLen - fragExtHeaderLen) / 8) * 8
        if (maxFragPayload < 8) return listOf(fullPacket)

        val fragId = fragmentIdGenerator.getAndIncrement()
        val fragments = ArrayList<ByteArray>((totalUpperLen + maxFragPayload - 1) / maxFragPayload)
        var offset = 0

        while (offset < totalUpperLen) {
            val chunkLen = minOf(maxFragPayload, totalUpperLen - offset)
            val moreFragments = offset + chunkLen < totalUpperLen
            val payloadLengthField = fragExtHeaderLen + chunkLen
            val fragPacket = ByteArray(ipv6HeaderLen + payloadLengthField)

            // Copy 40-byte IPv6 base header
            System.arraycopy(fullPacket, 0, fragPacket, 0, ipv6HeaderLen)
            val bb = ByteBuffer.wrap(fragPacket)
            bb.putShort(4, payloadLengthField.toShort())
            bb.put(6, 44.toByte()) // Next Header: Fragment Header (44)

            // 8-byte IPv6 Fragment Header at offset 40
            bb.put(40, 17.toByte()) // Next Header: UDP (17)
            bb.put(41, 0.toByte()) // Reserved
            val fragOffsetAndM = ((offset / 8) shl 3) or (if (moreFragments) 1 else 0)
            bb.putShort(42, fragOffsetAndM.toShort())
            bb.putInt(44, fragId)

            System.arraycopy(fullPacket, ipv6HeaderLen + offset, fragPacket, ipv6HeaderLen + fragExtHeaderLen, chunkLen)
            fragments.add(fragPacket)
            offset += chunkLen
        }

        return fragments
    }

    /**
     * Wraps a DNS response payload into an IP/UDP packet, reversing source and
     * destination IPs and ports, and computing accurate checksums.
     */
    fun wrapDnsResponseInUdpIp(incomingPacket: IpUdpPacket, dnsResponsePayload: ByteArray): ByteArray {
        return if (incomingPacket.isIpv6) {
            wrapIpv6Udp(incomingPacket, dnsResponsePayload)
        } else {
            wrapIpv4Udp(incomingPacket, dnsResponsePayload)
        }
    }

    private fun wrapIpv4Udp(incomingPacket: IpUdpPacket, payload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val udpTotalLen = udpHeaderLen + payload.size
        val ipTotalLen = ipHeaderLen + udpTotalLen

        val packet = ByteArray(ipTotalLen)
        val bb = ByteBuffer.wrap(packet)

        // IPv4 Header
        bb.put(0x45.toByte()) // Version 4, IHL 5 (20 bytes)
        bb.put(0x00.toByte()) // ToS
        bb.putShort(ipTotalLen.toShort())
        bb.putShort(0x0000.toShort()) // Identification
        bb.putShort(0x0000.toShort()) // Flags: Allow fragmentation (DF=0)
        bb.put(64.toByte()) // TTL
        bb.put(17.toByte()) // Protocol: UDP
        bb.putShort(0.toShort()) // Checksum placeholder

        // Swap IPs: response src = query dst, response dst = query src
        bb.put(incomingPacket.dstIp)
        bb.put(incomingPacket.srcIp)

        // Calculate and insert IPv4 header checksum
        val ipChecksum = calculateInternetChecksum(packet, 0, ipHeaderLen)
        bb.putShort(10, ipChecksum.toShort())

        // UDP Header
        bb.putShort(incomingPacket.dstPort.toShort()) // Source Port (53)
        bb.putShort(incomingPacket.srcPort.toShort()) // Destination Port
        bb.putShort(udpTotalLen.toShort())
        bb.putShort(0.toShort()) // UDP Checksum placeholder

        // Copy Payload
        bb.put(payload)

        // Calculate UDP Checksum (with IPv4 pseudo-header)
        val udpChecksum = calculateUdpIpv4Checksum(
            srcIp = incomingPacket.dstIp,
            dstIp = incomingPacket.srcIp,
            udpPacket = packet,
            udpOffset = ipHeaderLen,
            udpLength = udpTotalLen
        )
        bb.putShort(ipHeaderLen + 6, udpChecksum.toShort())

        return packet
    }

    private fun wrapIpv6Udp(incomingPacket: IpUdpPacket, payload: ByteArray): ByteArray {
        val ipHeaderLen = 40
        val udpHeaderLen = 8
        val udpTotalLen = udpHeaderLen + payload.size
        val ipTotalLen = ipHeaderLen + udpTotalLen

        val packet = ByteArray(ipTotalLen)
        val bb = ByteBuffer.wrap(packet)

        // IPv6 Header (40 bytes)
        bb.putInt(0x60000000) // Version 6, Traffic Class 0, Flow Label 0
        bb.putShort(udpTotalLen.toShort()) // Payload length (UDP length)
        bb.put(17.toByte()) // Next Header: UDP
        bb.put(64.toByte()) // Hop Limit

        // Swap IPv6 Addresses
        bb.put(incomingPacket.dstIp)
        bb.put(incomingPacket.srcIp)

        // UDP Header
        bb.putShort(incomingPacket.dstPort.toShort())
        bb.putShort(incomingPacket.srcPort.toShort())
        bb.putShort(udpTotalLen.toShort())
        bb.putShort(0.toShort()) // Checksum placeholder

        // Payload
        bb.put(payload)

        // Mandatory IPv6 UDP Checksum
        val udpChecksum = calculateUdpIpv6Checksum(
            srcIp = incomingPacket.dstIp,
            dstIp = incomingPacket.srcIp,
            udpPacket = packet,
            udpOffset = ipHeaderLen,
            udpLength = udpTotalLen
        )
        bb.putShort(ipHeaderLen + 6, udpChecksum.toShort())

        return packet
    }

    private fun calculateInternetChecksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length - 1) {
            val word = ((buffer[i].toInt() and 0xFF) shl 8) or (buffer[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < offset + length) {
            sum += (buffer[i].toInt() and 0xFF) shl 8
        }
        while (sum > 0xFFFF) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun calculateUdpIpv4Checksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpPacket: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        var sum = 0L

        // Pseudo Header: Src IP (4) + Dst IP (4) + Zero (1) + Protocol (1) + UDP Length (2)
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += 17 // Protocol UDP
        sum += udpLength

        // UDP Packet data
        var i = udpOffset
        while (i < udpOffset + udpLength - 1) {
            val word = ((udpPacket[i].toInt() and 0xFF) shl 8) or (udpPacket[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < udpOffset + udpLength) {
            sum += (udpPacket[i].toInt() and 0xFF) shl 8
        }

        while (sum > 0xFFFF) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        val result = sum.inv().toInt() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }

    private fun calculateUdpIpv6Checksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpPacket: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        var sum = 0L

        // Pseudo-header IPv6: Src IP (16 bytes) + Dst IP (16 bytes) + UDP Length (4 bytes) + Next Header (4 bytes)
        for (i in 0 until 16 step 2) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
        }
        for (i in 0 until 16 step 2) {
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
        }
        sum += udpLength shr 16
        sum += udpLength and 0xFFFF
        sum += 17 // Next Header

        // UDP header + payload
        var i = udpOffset
        while (i < udpOffset + udpLength - 1) {
            val word = ((udpPacket[i].toInt() and 0xFF) shl 8) or (udpPacket[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < udpOffset + udpLength) {
            sum += (udpPacket[i].toInt() and 0xFF) shl 8
        }

        while (sum > 0xFFFF) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        val result = sum.inv().toInt() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }
}

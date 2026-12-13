package com.zevbuild.zevblock.vpn

/**
 * ShieldVpnService is a deprecated compatibility alias of DnsBlockerVpnService.
 * Only DnsBlockerVpnService is registered in AndroidManifest.xml to prevent duplicate VPN profiles.
 */
@Deprecated("Use DnsBlockerVpnService directly", ReplaceWith("DnsBlockerVpnService"))
class ShieldVpnService : DnsBlockerVpnService()

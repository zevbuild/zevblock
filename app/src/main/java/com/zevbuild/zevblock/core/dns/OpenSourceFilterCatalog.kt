package com.zevbuild.zevblock.core.dns

/**
 * Curated open-source adult domain blocklist presets supported by ZevBlock.
 */
enum class AdultFilterPreset(
    val id: String,
    val displayName: String,
    val description: String,
    val approxSizeLabel: String,
    val primaryUrl: String,
    val mirrorUrl: String? = null,
    val defaultEnabled: Boolean
) {
    HAGEZI_NSFW(
        id = "hagezi_nsfw",
        displayName = "HaGeZi NSFW",
        description = "Maintained adult & porn domain blocklist",
        approxSizeLabel = "~1.7 MB",
        primaryUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        mirrorUrl = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt",
        defaultEnabled = true
    ),
    STEVENBLACK_PORN(
        id = "stevenblack_porn",
        displayName = "StevenBlack Porn",
        description = "Open-source hosts-based adult domain extension",
        approxSizeLabel = "~1.9 MB",
        primaryUrl = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        mirrorUrl = null,
        defaultEnabled = true
    ),
    OISD_NSFW(
        id = "oisd_nsfw",
        displayName = "OISD NSFW",
        description = "Comprehensive wildcard adult blocklist (~446k domains, higher RAM)",
        approxSizeLabel = "~7.4 MB",
        primaryUrl = "https://nsfw.oisd.nl/domainswild2",
        mirrorUrl = null,
        defaultEnabled = false
    );

    companion object {
        fun fromId(id: String): AdultFilterPreset? = entries.firstOrNull { it.id == id }

        fun defaultEnabledIds(): Set<String> =
            entries.filter { it.defaultEnabled }.mapTo(HashSet()) { it.id }
    }
}

/**
 * Snapshot of open-source adult filter sync status, active presets, and loaded domain counts.
 */
data class FilterSyncState(
    val isSyncing: Boolean = false,
    val lastSyncMs: Long = 0L,
    val enabledPresetIds: Set<String> = emptySet(),
    val perPresetCounts: Map<String, Int> = emptyMap(),
    val totalSyncedDomains: Int = 0,
    val autoSyncEnabled: Boolean = true,
    val wifiOnly: Boolean = true,
    val lastError: String? = null
)

package com.zevbuild.zevblock.core.accessibility

import com.zevbuild.zevblock.accessibility.ShieldAccessibilityService

/**
 * TrustedAppExemptions:
 * Fixed, immutable allowlist of accounting, spreadsheet, finance, and banking apps whose
 * on-screen text is exempt from NSFW keyword screening (prevents false positives on ledger
 * abbreviations, invoice codes, and numeric values).
 *
 * Security invariants:
 * - No user-editable custom app picker.
 * - Explicitly returns false for browsers, Settings/PackageInstaller packages, and messaging apps.
 */
object TrustedAppExemptions {

    val ACCOUNTING_AND_FINANCE_PACKAGES: Set<String> = setOf(
        // Spreadsheets & Office Suites
        "com.microsoft.office.excel",
        "com.microsoft.office.officehubrow",
        "com.google.android.apps.docs.editors.sheets",
        "cn.wps.moffice_eng",
        "cn.wps.moffice_i18n",
        "com.zoho.sheet.android",
        "com.zoho.sheet",
        "com.mobisystems.office",

        // Accounting, Invoicing & Ledger Apps
        "com.zoho.books",
        "com.zoho.invoice",
        "com.zoho.invoicegenerator",
        "solutions.tally.gettallydata",
        "com.intuit.qbaccounting",
        "in.android.vyapar",
        "com.vaibhavkalpe.android.khatabook",

        // UPI, Payments & Banking
        "com.google.android.apps.nbu.paisa.user",
        "com.phonepe.app",
        "net.one97.paytm",
        "in.org.npci.upiapp",

        // Calculator
        "com.google.android.calculator"
    )

    fun isScreenTextExemptApp(packageName: String, isBrowser: (String) -> Boolean): Boolean {
        val normalized = packageName.trim()
        if (normalized.isEmpty()) return false
        if (isBrowser(normalized)) return false
        if (SettingsTamperGuard.SETTINGS_PACKAGES.contains(normalized)) return false
        if (ShieldAccessibilityService.isMessagingApp(normalized)) return false
        return ACCOUNTING_AND_FINANCE_PACKAGES.contains(normalized)
    }
}

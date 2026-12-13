package com.zevbuild.zevblock

import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NsfwDetectorAndLexiconTest {

    private val detector = NsfwContentDetector()

    @Test
    fun maskedXxx_digitAdjacentPatterns_doNotTrigger() {
        val benignInputs = listOf(
            "1234-XXX-5678",
            "Card ending 1234-XXX-5678",
            "XXX/2026",
            "99-XXX-01",
            "XXX-450",
            "Batch 2026:XXX",
            "ID_12_XXX_34",
            "Ref 10.XXX",
            "Account 1234 XXX"
        )
        for (input in benignInputs) {
            val result = detector.analyze(input)
            assertFalse("Expected clean for digit-masked '$input', matched '${result.matchedTerm}'", result.isNsfw)
        }
    }

    @Test
    fun maskedXxx_currencyAndAccountingCues_doNotTrigger() {
        val benignInputs = listOf(
            "\$XXX",
            "₹XXX",
            "€XXX",
            "£XXX",
            "Rs. XXX",
            "INR XXX",
            "USD XXX",
            "EUR XXX",
            "Amount XXX USD",
            "A/C XXX",
            "ACCT-XXX",
            "INV-XXX",
            "INV/XXX",
            "TXN-XXX",
            "REF-XXX",
            "GST-XXX",
            "[XXX]",
            "(XXX)",
            "Your A/C XXX-450 was debited ₹XXX via TXN-XXX for INV/XXX"
        )
        for (input in benignInputs) {
            val result = detector.analyze(input)
            assertFalse("Expected clean for accounting-masked '$input', matched '${result.matchedTerm}'", result.isNsfw)
        }
    }

    @Test
    fun xxx_urlsSearchQueriesAndExplicitPlainText_stillBlock() {
        val explicitInputs = listOf(
            "https://bestcams.xxx",
            "https://example.com/xxx/",
            "https://example.com/xxx",
            "http://example.com/xxx",
            "www.example.com/xxx",
            "https://www.google.com/search?q=xxx",
            "https://duckduckgo.com/?q=1234-xxx-5678",
            "watch xxx",
            "xxx video",
            "free xxx",
            "xxx site",
            "xxx movies",
            "xxx",
            "Invoice INV-XXX and watch xxx"
        )
        for (input in explicitInputs) {
            val result = detector.analyze(input)
            assertTrue("Expected NSFW block for '$input'", result.isNsfw)
        }
    }

    @Test
    fun multiLanguageLexicon_blocksExplicitTermsAcrossRegions() {
        val explicitTerms = listOf(
            // Hindi & Hinglish
            "chudai",
            "chut",
            "lund",
            "bhosdike",
            "desi sex",
            "सेक्स",
            "पोर्न",
            "चुदाई",
            "हस्तमैथुन",
            // Arabic
            "سكس",
            "إباحي",
            "إباحية",
            "نيك",
            "شرموطة",
            // Indonesian / Malay
            "bokep",
            "bugil",
            "ngentot",
            "lucah",
            // Turkish
            "sikiş",
            "sikis",
            "amcık",
            "orospu",
            "yarrak",
            // Russian
            "порно",
            "секс",
            "сиськи",
            "минет",
            "хентай",
            // Italian
            "sesso",
            "pompino",
            "scopata",
            "masturbazione",
            "pornostar"
        )
        for (term in explicitTerms) {
            val result = detector.analyze(term)
            assertTrue("Expected NSFW block for multilingual term '$term'", result.isNsfw)
            val queryResult = detector.analyze("https://www.google.com/search?q=$term")
            assertTrue("Expected NSFW block for multilingual search '$term'", queryResult.isNsfw)
        }
    }

    @Test
    fun multiLanguageLexicon_benignWords_doNotFalseTrigger() {
        val benignInputs = listOf(
            "I got it yesterday",
            "E. coli bacteria research",
            "Guerra di Troia history",
            "Sega Genesis console",
            "Randi attended the conference",
            "https://www.cambridge.org/dictionary",
            "superficial wound care",
            "сексуальное здоровье" // benign Russian phrase without standalone "секс"
        )
        for (input in benignInputs) {
            val result = detector.analyze(input)
            assertFalse("Expected clean for benign '$input', matched '${result.matchedTerm}'", result.isNsfw)
        }
    }
}

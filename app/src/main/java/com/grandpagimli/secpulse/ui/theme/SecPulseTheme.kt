package com.grandpagimli.secpulse.ui.theme

import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import java.time.LocalDate
import java.time.Month
import kotlin.random.Random

enum class AppThemePreset(val displayName: String, val badge: String) {
    TACTICAL_DARK("Tactical Dark", "SOC Default"),
    TACTICAL_LIGHT("Tactical Light", "Daylight"),
    AUTO_HOLIDAY("Auto-Holiday", "Seasonal"),
    HOLIDAY_CHRISTMAS("Festive Pine & Crimson", "Dec Holiday"),
    HOLIDAY_HALLOWEEN("Spooky Phosphor", "Oct Holiday"),
    HOLIDAY_JULY4("Patriot Ops", "July 4th"),
    HOLIDAY_NEW_YEAR("Cyber New Year", "New Year"),
    RANDOM_SEED("Procedural Random", "Custom Seed")
}

@Immutable
data class SecPulseExtendedColors(
    val criticalBadge: Color,
    val kevBadge: Color,
    val patchedBadge: Color,
    val codeBlockBg: Color,
    val headerAccentIcon: String
)

val LocalSecPulseColors = staticCompositionLocalOf {
    SecPulseExtendedColors(
        criticalBadge = Color(0xFFFF5252),
        kevBadge = Color(0xFFFFB300),
        patchedBadge = Color(0xFF00E676),
        codeBlockBg = Color(0xFF0A0F14),
        headerAccentIcon = "🛡️"
    )
}

object SecPulsePalettes {
    val TacticalDark = darkColorScheme(
        primary = Color(0xFF38BDF8),
        onPrimary = Color(0xFF002638),
        secondary = Color(0xFFF59E0B),
        background = Color(0xFF0B1118),
        surface = Color(0xFF111923),
        surfaceVariant = Color(0xFF1B2634),
        onBackground = Color(0xFFE2E8F0),
        onSurface = Color(0xFFE2E8F0),
        error = Color(0xFFF87171)
    )

    val TacticalLight = lightColorScheme(
        primary = Color(0xFF0284C7),
        onPrimary = Color.White,
        secondary = Color(0xFFD97706),
        background = Color(0xFFF8FAFC),
        surface = Color.White,
        surfaceVariant = Color(0xFFE2E8F0),
        onBackground = Color(0xFF0F172A),
        onSurface = Color(0xFF0F172A),
        error = Color(0xFFDC2626)
    )

    val ChristmasDark = darkColorScheme(
        primary = Color(0xFF34D399),
        onPrimary = Color(0xFF022C22),
        secondary = Color(0xFFFBBF24),
        tertiary = Color(0xFFFB7185),
        background = Color(0xFF081712),
        surface = Color(0xFF0F241D),
        surfaceVariant = Color(0xFF18362C),
        onBackground = Color(0xFFECFDF5),
        onSurface = Color(0xFFECFDF5),
        error = Color(0xFFF43F5E)
    )

    val HalloweenDark = darkColorScheme(
        primary = Color(0xFFFB923C),
        onPrimary = Color(0xFF2B1100),
        secondary = Color(0xFFA3E635),
        tertiary = Color(0xFFC084FC),
        background = Color(0xFF120D16),
        surface = Color(0xFF1C1423),
        surfaceVariant = Color(0xFF2B1F36),
        onBackground = Color(0xFFF3E8FF),
        onSurface = Color(0xFFF3E8FF),
        error = Color(0xFFFF5252)
    )

    val July4Dark = darkColorScheme(
        primary = Color(0xFF60A5FA),
        onPrimary = Color(0xFF0A192F),
        secondary = Color(0xFFF87171),
        tertiary = Color(0xFFE2E8F0),
        background = Color(0xFF0A1124),
        surface = Color(0xFF111C38),
        surfaceVariant = Color(0xFF1B2B52),
        onBackground = Color(0xFFF1F5F9),
        onSurface = Color(0xFFF1F5F9),
        error = Color(0xFFEF4444)
    )

    val NewYearDark = darkColorScheme(
        primary = Color(0xFFFDE047),
        onPrimary = Color(0xFF1F1A00),
        secondary = Color(0xFF38BDF8),
        background = Color(0xFF0B0E1D),
        surface = Color(0xFF13182E),
        surfaceVariant = Color(0xFF1E2647),
        onBackground = Color(0xFFF8FAFC),
        onSurface = Color(0xFFF8FAFC)
    )

    fun fromRandomSeed(seed: Long): ColorScheme {
        val rng = Random(seed)
        val primaryHue = rng.nextFloat() * 360f
        val secondaryHue = (primaryHue + 135f + rng.nextFloat() * 45f) % 360f
        return darkColorScheme(
            primary = Color.hsl(primaryHue, 0.78f, 0.66f),
            onPrimary = Color.hsl(primaryHue, 0.85f, 0.14f),
            secondary = Color.hsl(secondaryHue, 0.75f, 0.64f),
            background = Color.hsl(primaryHue, 0.24f, 0.07f),
            surface = Color.hsl(primaryHue, 0.22f, 0.11f),
            surfaceVariant = Color.hsl(primaryHue, 0.20f, 0.17f),
            onBackground = Color(0xFFF1F5F9),
            onSurface = Color(0xFFF1F5F9)
        )
    }

    fun resolveHoliday(today: LocalDate = LocalDate.now()): AppThemePreset = when {
        today.month == Month.DECEMBER -> AppThemePreset.HOLIDAY_CHRISTMAS
        today.month == Month.OCTOBER -> AppThemePreset.HOLIDAY_HALLOWEEN
        today.month == Month.JULY && today.dayOfMonth in 1..7 -> AppThemePreset.HOLIDAY_JULY4
        (today.month == Month.DECEMBER && today.dayOfMonth >= 30) ||
            (today.month == Month.JANUARY && today.dayOfMonth <= 5) -> AppThemePreset.HOLIDAY_NEW_YEAR
        else -> AppThemePreset.TACTICAL_DARK
    }
}

@Composable
fun SecPulseDynamicTheme(
    preset: AppThemePreset,
    randomSeed: Long = 20261211L,
    content: @Composable () -> Unit
) {
    val effective = if (preset == AppThemePreset.AUTO_HOLIDAY) SecPulsePalettes.resolveHoliday() else preset

    val scheme = when (effective) {
        AppThemePreset.TACTICAL_DARK -> SecPulsePalettes.TacticalDark
        AppThemePreset.TACTICAL_LIGHT -> SecPulsePalettes.TacticalLight
        AppThemePreset.HOLIDAY_CHRISTMAS -> SecPulsePalettes.ChristmasDark
        AppThemePreset.HOLIDAY_HALLOWEEN -> SecPulsePalettes.HalloweenDark
        AppThemePreset.HOLIDAY_JULY4 -> SecPulsePalettes.July4Dark
        AppThemePreset.HOLIDAY_NEW_YEAR -> SecPulsePalettes.NewYearDark
        AppThemePreset.RANDOM_SEED -> SecPulsePalettes.fromRandomSeed(randomSeed)
        AppThemePreset.AUTO_HOLIDAY -> SecPulsePalettes.TacticalDark
    }

    val extended = when (effective) {
        AppThemePreset.HOLIDAY_CHRISTMAS -> SecPulseExtendedColors(
            Color(0xFFFB7185), Color(0xFFFBBF24), Color(0xFF34D399), Color(0xFF05100C), "🎄"
        )
        AppThemePreset.HOLIDAY_HALLOWEEN -> SecPulseExtendedColors(
            Color(0xFFFF5252), Color(0xFFFB923C), Color(0xFFA3E635), Color(0xFF0B080E), "🎃"
        )
        AppThemePreset.HOLIDAY_JULY4 -> SecPulseExtendedColors(
            Color(0xFFF87171), Color(0xFF60A5FA), Color(0xFF34D399), Color(0xFF060B18), "🎆"
        )
        AppThemePreset.HOLIDAY_NEW_YEAR -> SecPulseExtendedColors(
            Color(0xFFF87171), Color(0xFFFDE047), Color(0xFF38BDF8), Color(0xFF070914), "🥂"
        )
        else -> SecPulseExtendedColors(
            Color(0xFFF87171), Color(0xFFF59E0B), Color(0xFF10B981), scheme.background, "🛡️"
        )
    }

    CompositionLocalProvider(LocalSecPulseColors provides extended) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

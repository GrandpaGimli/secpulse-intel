package com.grandpagimli.secpulse.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import com.grandpagimli.secpulse.domain.ExploitMaturity

object SocColors {
    val Critical = Color(0xFFFF4D4D)
    val High = Color(0xFFFF9F43)
    val Warn = Color(0xFFFFD166)
    val Info = Color(0xFF4FC3F7)
    val Muted = Color(0xFF8A99A8)
    val Ok = Color(0xFF5CD68A)
}

private val SocScheme = darkColorScheme(
    primary = Color(0xFF4FC3F7),
    onPrimary = Color(0xFF00212E),
    secondary = Color(0xFF80CBC4),
    onSecondary = Color(0xFF00201D),
    tertiary = Color(0xFFFFD166),
    background = Color(0xFF0B0F14),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF121820),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF1B2430),
    onSurfaceVariant = Color(0xFF9FB0C0),
    surfaceContainer = Color(0xFF161E28),
    surfaceContainerHigh = Color(0xFF1B2430),
    error = Color(0xFFFF6B6B),
    outline = Color(0xFF3A4757),
)

fun maturityColor(m: ExploitMaturity): Color = when (m) {
    ExploitMaturity.ACTIVE_EXPLOITATION -> SocColors.Critical
    ExploitMaturity.PUBLIC_POC_AVAILABLE -> SocColors.High
    ExploitMaturity.HIGH_EXPLOIT_LIKELIHOOD -> SocColors.Warn
    ExploitMaturity.PATCH_REGRESSION_RISK -> SocColors.Info
    ExploitMaturity.STANDARD_ADVISORY -> SocColors.Muted
}

@Composable
fun SecPulseTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = SocScheme, content = content)
}

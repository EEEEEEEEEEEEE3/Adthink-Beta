package com.adthink.vpn.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Adthink brand palette. */
object AC {
    val Bg = Color(0xFF0B1220)
    val Surface = Color(0xFF111A2E)
    val Surface2 = Color(0xFF17233B)
    val Stroke = Color(0xFF1F2D48)
    val Emerald = Color(0xFF34D399)
    val Green = Color(0xFF5BCB7E)
    val Blue = Color(0xFF60A5FA)
    val Text = Color(0xFFE8EEF8)
    val Muted = Color(0xFF8EA2BE)
    val Red = Color(0xFFF87171)
    val Amber = Color(0xFFFBBF24)
    val Ink = Color(0xFF052E22)
}

private val AdthinkScheme = darkColorScheme(
    primary = AC.Emerald,
    onPrimary = AC.Ink,
    primaryContainer = Color(0xFF113B2F),
    onPrimaryContainer = AC.Emerald,
    secondary = AC.Blue,
    onSecondary = Color(0xFF0A1930),
    background = AC.Bg,
    onBackground = AC.Text,
    surface = AC.Surface,
    onSurface = AC.Text,
    surfaceVariant = AC.Surface2,
    onSurfaceVariant = AC.Muted,
    outline = AC.Stroke,
    error = AC.Red,
    onError = Color(0xFF2A0B0B),
)

@Composable
fun AdthinkTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = AdthinkScheme, content = content)
}

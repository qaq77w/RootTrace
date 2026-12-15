package com.yg.roottrace.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import com.yg.roottrace.model.ScanCategory
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme

data class TraceColors(
    val dark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceAlt: Color,
    val surfaceStrong: Color,
    val text: Color,
    val textSecondary: Color,
    val textTertiary: Color,
    val divider: Color,
    val accent: Color,
    val accentDeep: Color,
    val accentSoft: Color,
    val onAccent: Color,
    val success: Color,
    val successSoft: Color,
    val warning: Color,
    val warningSoft: Color,
    val danger: Color,
    val dangerSoft: Color,
    val purple: Color,
    val purpleSoft: Color,
    val teal: Color,
    val tealSoft: Color,
    val heroStart: Color,
    val heroEnd: Color,
)

private val Light = TraceColors(
    dark = false,
    background = Color(0xFFF4F6FA),
    surface = Color(0xFFFFFFFF),
    surfaceAlt = Color(0xFFEEF2F8),
    surfaceStrong = Color(0xFFE4EAF3),
    text = Color(0xFF101318),
    textSecondary = Color(0xFF6B7280),
    textTertiary = Color(0xFF9AA2AF),
    divider = Color(0xFFE5E9F1),
    accent = Color(0xFF1677FF),
    accentDeep = Color(0xFF0B5CD6),
    accentSoft = Color(0xFFE8F2FF),
    onAccent = Color(0xFFFFFFFF),
    success = Color(0xFF16A34A),
    successSoft = Color(0xFFE7F8ED),
    warning = Color(0xFFD97706),
    warningSoft = Color(0xFFFFF3DE),
    danger = Color(0xFFE5484D),
    dangerSoft = Color(0xFFFFEBEC),
    purple = Color(0xFF7857E8),
    purpleSoft = Color(0xFFF0EBFF),
    teal = Color(0xFF0F9B8E),
    tealSoft = Color(0xFFE3F7F4),
    heroStart = Color(0xFF1265F2),
    heroEnd = Color(0xFF4E9DFF),
)

private val Dark = TraceColors(
    dark = true,
    background = Color(0xFF0A0C10),
    surface = Color(0xFF151920),
    surfaceAlt = Color(0xFF1E242F),
    surfaceStrong = Color(0xFF293141),
    text = Color(0xFFF2F5FA),
    textSecondary = Color(0xFFA0A9B8),
    textTertiary = Color(0xFF737D8D),
    divider = Color(0xFF252D3A),
    accent = Color(0xFF68A8FF),
    accentDeep = Color(0xFF9BC6FF),
    accentSoft = Color(0xFF162742),
    onAccent = Color(0xFF07111F),
    success = Color(0xFF58D68D),
    successSoft = Color(0xFF122B1E),
    warning = Color(0xFFF4B75A),
    warningSoft = Color(0xFF312516),
    danger = Color(0xFFFF777B),
    dangerSoft = Color(0xFF351A1E),
    purple = Color(0xFFB59BFF),
    purpleSoft = Color(0xFF271F42),
    teal = Color(0xFF55D6C9),
    tealSoft = Color(0xFF102D2B),
    heroStart = Color(0xFF175BCC),
    heroEnd = Color(0xFF2C6FC2),
)

private val LocalTraceColors = staticCompositionLocalOf { Light }

@Composable
fun RootTraceTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    MiuixTheme(colors = if (dark) darkColorScheme() else lightColorScheme()) {
        CompositionLocalProvider(LocalTraceColors provides if (dark) Dark else Light) {
            content()
        }
    }
}

@Composable
fun traceColors(): TraceColors = LocalTraceColors.current

fun categoryColor(category: ScanCategory, colors: TraceColors): Color = when (category) {
    ScanCategory.ACE -> colors.accent
    ScanCategory.ROOT -> colors.warning
    ScanCategory.CHEAT -> colors.danger
    ScanCategory.LSP -> colors.purple
    ScanCategory.PACKAGE -> colors.teal
}

fun categorySoftColor(category: ScanCategory, colors: TraceColors): Color = when (category) {
    ScanCategory.ACE -> colors.accentSoft
    ScanCategory.ROOT -> colors.warningSoft
    ScanCategory.CHEAT -> colors.dangerSoft
    ScanCategory.LSP -> colors.purpleSoft
    ScanCategory.PACKAGE -> colors.tealSoft
}

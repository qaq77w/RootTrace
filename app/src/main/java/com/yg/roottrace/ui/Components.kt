package com.yg.roottrace.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yg.roottrace.R
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.Severity
import com.yg.roottrace.model.TargetGroup
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun PageHeader(
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    actions: (@Composable RowScope.() -> Unit)? = null,
) {
    val colors = traceColors()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = colors.text,
                fontSize = 27.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                color = colors.textSecondary,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (actions != null) {
            Spacer(Modifier.width(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, content = actions)
        }
    }
}

@Composable
fun RoundIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color = traceColors().text,
    background: Color = traceColors().surface,
    enabled: Boolean = true,
) {
    Box(
        modifier = modifier
            .size(42.dp)
            .clip(CircleShape)
            .background(background)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = if (enabled) tint else traceColors().textTertiary,
            modifier = Modifier.size(21.dp),
        )
    }
}

@Composable
fun PillButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    container: Color = traceColors().accent,
    content: Color = traceColors().onAccent,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    fontSize: Int = 14,
) {
    val colors = traceColors()
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(15.dp))
            .background(if (enabled) container else container.copy(alpha = 0.45f))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 18.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (enabled) content else colors.textTertiary,
                modifier = Modifier.size(17.dp),
            )
            Spacer(Modifier.width(7.dp))
        }
        Text(
            text = text,
            color = if (enabled) content else colors.textTertiary,
            fontSize = fontSize.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
        )
    }
}

@Composable
fun OutlinePillButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    content: Color = traceColors().accent,
    icon: ImageVector? = null,
) {
    val colors = traceColors()
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(15.dp))
            .border(1.dp, if (enabled) content.copy(alpha = 0.28f) else colors.divider, RoundedCornerShape(15.dp))
            .background(colors.surface.copy(alpha = 0.72f))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 15.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (enabled) content else colors.textTertiary,
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            color = if (enabled) content else colors.textTertiary,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
        )
    }
}

@Composable
fun Pill(
    text: String,
    foreground: Color,
    background: Color,
    modifier: Modifier = Modifier,
    fontSize: Int = 10,
    fontWeight: FontWeight = FontWeight.SemiBold,
    maxLines: Int = 1,
) {
    Text(
        text = text,
        color = foreground,
        fontSize = fontSize.sp,
        fontWeight = fontWeight,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(background)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    )
}

@Composable
fun SearchBox(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
) {
    val colors = traceColors()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(46.dp)
            .clip(RoundedCornerShape(15.dp))
            .background(colors.surfaceAlt)
            .padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.Search,
            contentDescription = null,
            tint = colors.textTertiary,
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(9.dp))
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier.weight(1f),
            singleLine = true,
            textStyle = TextStyle(color = colors.text, fontSize = 14.sp),
            cursorBrush = SolidColor(colors.accent),
            decorationBox = { inner ->
                if (value.isEmpty()) {
                    Text(text = placeholder, color = colors.textTertiary, fontSize = 14.sp, maxLines = 1)
                }
                inner()
            },
        )
    }
}

@Composable
fun ToggleSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val colors = traceColors()
    Box(
        modifier = modifier
            .width(48.dp)
            .height(28.dp)
            .clip(CircleShape)
            .background(
                when {
                    !enabled -> colors.surfaceStrong.copy(alpha = 0.55f)
                    checked -> colors.accent
                    else -> colors.surfaceStrong
                },
            )
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(3.dp),
        contentAlignment = if (checked) Alignment.CenterEnd else Alignment.CenterStart,
    ) {
        Box(
            modifier = Modifier
                .size(22.dp)
                .clip(CircleShape)
                .background(if (enabled) colors.surface else colors.surface.copy(alpha = 0.65f)),
        )
    }
}

@Composable
fun ThinProgress(
    progress: Float,
    modifier: Modifier = Modifier,
    track: Color = traceColors().surfaceStrong,
    fill: Color = traceColors().accent,
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(5.dp)
            .clip(CircleShape)
            .background(track),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(progress.coerceIn(0f, 1f))
                .height(5.dp)
                .clip(CircleShape)
                .background(fill),
        )
    }
}

@Composable
fun CategoryBadge(
    category: ScanCategory,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
    dimmed: Boolean = false,
) {
    val colors = traceColors()
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(14.dp))
            .background(categorySoftColor(category, colors)),
        contentAlignment = Alignment.Center,
    ) {
        if (category == ScanCategory.CHEAT) {
            Image(
                painter = painterResource(id = R.drawable.ic_category_vuln),
                contentDescription = category.label,
                modifier = Modifier.size(size * 0.78f),
                alpha = if (dimmed) 0.55f else 1f,
            )
        } else {
            Icon(
                imageVector = categoryIcon(category),
                contentDescription = category.label,
                tint = if (dimmed) categoryColor(category, colors).copy(alpha = 0.5f) else categoryColor(category, colors),
                modifier = Modifier.size(size * 0.5f),
            )
        }
    }
}

fun categoryIcon(category: ScanCategory): ImageVector = when (category) {
    ScanCategory.ACE -> Icons.Rounded.Shield
    ScanCategory.ROOT -> Icons.Rounded.LockOpen
    ScanCategory.CHEAT -> Icons.Rounded.BugReport
    ScanCategory.LSP -> Icons.Rounded.Extension
    ScanCategory.PACKAGE -> Icons.Rounded.Apps
}

@Composable
fun severityColor(severity: Severity, colors: TraceColors = traceColors()): Color = when (severity) {
    Severity.INFO -> colors.textSecondary
    Severity.LOW -> colors.teal
    Severity.MEDIUM -> colors.warning
    Severity.HIGH -> colors.danger
    Severity.CRITICAL -> Color(0xFFC81E4A)
}

@Composable
fun SeverityPill(severity: Severity, modifier: Modifier = Modifier) {
    val colors = traceColors()
    val foreground = severityColor(severity, colors)
    Pill(
        text = severity.label,
        foreground = foreground,
        background = foreground.copy(alpha = if (colors.dark) 0.17f else 0.10f),
        modifier = modifier,
    )
}

@Composable
fun InfoCard(
    modifier: Modifier = Modifier,
    background: Color = traceColors().surface,
    content: @Composable () -> Unit,
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(22.dp))
            .background(background)
            .padding(16.dp),
    ) {
        content()
    }
}

@Composable
fun HeroGradient(colors: TraceColors): Brush =
    Brush.linearGradient(listOf(colors.heroStart, colors.heroEnd))

/** Window-friendly, icon-only action used in page headers. */
@Composable
fun HeaderIconAction(
    icon: ImageVector,
    description: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    tint: Color = traceColors().text,
) {
    RoundIconButton(
        icon = icon,
        contentDescription = description,
        onClick = onClick,
        enabled = enabled,
        tint = tint,
        background = traceColors().surfaceAlt,
    )
}

@Composable
fun EmptyState(
    title: String,
    body: String,
    actionLabel: String,
    onAction: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = traceColors()
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 28.dp, vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(68.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(colors.accentSoft),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = colors.accent,
                modifier = Modifier.size(32.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(text = title, color = colors.text, fontSize = 18.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        Spacer(Modifier.height(6.dp))
        Text(
            text = body,
            color = colors.textSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(18.dp))
        PillButton(text = actionLabel, onClick = onAction)
    }
}

@Composable
fun DividerLine(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(traceColors().divider),
    )
}

fun targetGroupLabel(group: TargetGroup): String = group.kind.label

@Suppress("unused")
@Composable
fun MonoText(text: String, color: Color, modifier: Modifier = Modifier, fontSize: Int = 11) {
    Text(
        text = text,
        color = color,
        fontSize = fontSize.sp,
        fontFamily = FontFamily.Monospace,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier,
    )
}

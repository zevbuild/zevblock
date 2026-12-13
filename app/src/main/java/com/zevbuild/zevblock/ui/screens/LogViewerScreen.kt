package com.zevbuild.zevblock.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerticalAlignBottom
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.diagnostics.LogEntry
import com.zevbuild.zevblock.core.diagnostics.LogLevel
import com.zevbuild.zevblock.core.diagnostics.LogStore
import com.zevbuild.zevblock.ui.components.ZevStatusBadge
import com.zevbuild.zevblock.ui.theme.ZevTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * In-App Diagnostic Log Viewer:
 * Surfaces privacy-sanitized operational logs across VPN, DNS, Accessibility, Rules,
 * Security, Updater, UI, and System categories with live tailing, search, copy, and share.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogViewerScreen(
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val colors = ZevTheme.colors
    val scope = rememberCoroutineScope()

    val allLogs by AppLogger.logs.collectAsState()
    var selectedMinLevel by remember { mutableStateOf<LogLevel?>(null) }
    var selectedCategory by remember { mutableStateOf<LogCategory?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var autoScrollEnabled by remember { mutableStateOf(true) }
    var showClearConfirm by remember { mutableStateOf(false) }
    var expandedStackIds by remember { mutableStateOf<Set<Long>>(emptySet()) }

    val filteredLogs = remember(allLogs, selectedMinLevel, selectedCategory, searchQuery) {
        AppLogger.filterLogs(
            entries = allLogs,
            minLevel = selectedMinLevel,
            category = selectedCategory,
            query = searchQuery
        )
    }

    val listState = rememberLazyListState()
    LaunchedEffect(filteredLogs.size, autoScrollEnabled) {
        if (autoScrollEnabled && filteredLogs.isNotEmpty()) {
            listState.animateScrollToItem(filteredLogs.size - 1)
        }
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            containerColor = colors.surface,
            title = {
                Text(
                    text = "Clear Diagnostic Logs?",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = colors.textPrimary
                )
            },
            text = {
                Text(
                    text = "This will permanently delete all in-memory and rotated log files on this device.",
                    fontSize = 13.sp,
                    color = colors.textSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        LogStore.clear()
                        expandedStackIds = emptySet()
                        showClearConfirm = false
                        Toast.makeText(context, "Diagnostic logs cleared", Toast.LENGTH_SHORT).show()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.redBtn),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text("Clear Logs", fontWeight = FontWeight.Bold, color = colors.redBtnFg)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text("Cancel", color = colors.textMuted)
                }
            }
        )
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .testTag("log_viewer_screen"),
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("log_viewer_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back to Settings",
                            tint = colors.textPrimary
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = "Diagnostic Logs",
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "${filteredLogs.size} of ${allLogs.size} entries" +
                                if (autoScrollEnabled) " • Live" else " • Paused",
                            fontSize = 11.sp,
                            color = if (autoScrollEnabled) colors.green else colors.amberSoftText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = { autoScrollEnabled = !autoScrollEnabled },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("log_viewer_autoscroll_toggle")
                    ) {
                        Icon(
                            imageVector = if (autoScrollEnabled) Icons.Default.Pause else Icons.Default.VerticalAlignBottom,
                            contentDescription = if (autoScrollEnabled) "Pause auto-scroll" else "Resume auto-scroll",
                            tint = if (autoScrollEnabled) colors.green else colors.amberSoftText
                        )
                    }
                    IconButton(
                        onClick = {
                            val formatted = AppLogger.formatLogsForClipboard(filteredLogs)
                            if (formatted.isBlank()) {
                                Toast.makeText(context, "No matching logs to copy", Toast.LENGTH_SHORT).show()
                            } else {
                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                clipboard?.setPrimaryClip(ClipData.newPlainText("ZevBlock Diagnostic Logs", formatted))
                                Toast.makeText(context, "Copied ${filteredLogs.size} log entries", Toast.LENGTH_SHORT).show()
                            }
                        },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("log_viewer_copy_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.ContentCopy,
                            contentDescription = "Copy filtered logs",
                            tint = colors.textSecondary
                        )
                    }
                    IconButton(
                        onClick = {
                            scope.launch {
                                try {
                                    val exportedFile = withContext(Dispatchers.IO) {
                                        AppLogger.flushAsync()
                                        LogStore.exportLogs(context)
                                    }
                                    val uri = FileProvider.getUriForFile(
                                        context,
                                        "${context.packageName}.provider",
                                        exportedFile
                                    )
                                    val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_STREAM, uri)
                                        putExtra(Intent.EXTRA_SUBJECT, "ZevBlock Diagnostic Logs")
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    context.startActivity(
                                        Intent.createChooser(sendIntent, "Share Diagnostic Logs")
                                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    )
                                } catch (t: Throwable) {
                                    AppLogger.e(LogCategory.UI, "LogViewerScreen", "Failed to export diagnostic logs", t)
                                    Toast.makeText(context, "Could not export logs", Toast.LENGTH_SHORT).show()
                                }
                            }
                        },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("log_viewer_share_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Share,
                            contentDescription = "Share diagnostic logs",
                            tint = colors.teal
                        )
                    }
                    IconButton(
                        onClick = { showClearConfirm = true },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("log_viewer_clear_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.DeleteOutline,
                            contentDescription = "Clear diagnostic logs",
                            tint = colors.red
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.surface)
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Search Input
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                leadingIcon = {
                    Icon(Icons.Default.Search, contentDescription = null, tint = colors.textMuted)
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(
                            onClick = { searchQuery = "" },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(Icons.Default.Close, contentDescription = "Clear search", tint = colors.textMuted)
                        }
                    }
                },
                placeholder = {
                    Text(
                        text = "Filter by message or tag...",
                        color = colors.textMuted,
                        fontSize = 13.sp
                    )
                },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("log_viewer_search_input"),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.teal,
                    unfocusedBorderColor = colors.border,
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary,
                    focusedContainerColor = colors.surface,
                    unfocusedContainerColor = colors.surface
                )
            )

            // Level Filter Chips: All, Info+, Warn+, Error
            val levelOptions = listOf<Pair<String, LogLevel?>>(
                "All" to null,
                "Info+" to LogLevel.INFO,
                "Warn+" to LogLevel.WARN,
                "Error" to LogLevel.ERROR
            )
            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                items(levelOptions, key = { it.first }) { (label, level) ->
                    val selected = selectedMinLevel == level
                    val chipColor = when (level) {
                        LogLevel.ERROR -> colors.red
                        LogLevel.WARN -> colors.amber
                        LogLevel.INFO -> colors.teal
                        else -> colors.green
                    }
                    FilterPillChip(
                        label = label,
                        selected = selected,
                        accentColor = chipColor,
                        onClick = { selectedMinLevel = level }
                    )
                }
            }

            // Category Filter Chips: All, VPN, DNS, Accessibility, Security, Rules, Updater, UI, System
            val categoryOptions = listOf<Pair<String, LogCategory?>>(
                "All" to null,
                "VPN" to LogCategory.VPN,
                "DNS" to LogCategory.DNS,
                "Accessibility" to LogCategory.ACCESSIBILITY,
                "Security" to LogCategory.SECURITY,
                "Rules" to LogCategory.RULES,
                "Updater" to LogCategory.UPDATER,
                "UI" to LogCategory.UI,
                "System" to LogCategory.SYSTEM
            )
            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                items(categoryOptions, key = { it.first }) { (label, category) ->
                    FilterPillChip(
                        label = label,
                        selected = selectedCategory == category,
                        accentColor = colors.teal,
                        onClick = { selectedCategory = category }
                    )
                }
            }

            if (filteredLogs.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(RoundedCornerShape(14.dp))
                        .background(colors.surface)
                        .border(1.dp, colors.border, RoundedCornerShape(14.dp))
                        .padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (allLogs.isEmpty()) {
                            "No diagnostic log entries recorded yet."
                        } else {
                            "No log entries match the active filters."
                        },
                        fontSize = 13.sp,
                        color = colors.textSecondary
                    )
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("log_viewer_list"),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(filteredLogs, key = { it.id }) { entry ->
                        val isExpanded = expandedStackIds.contains(entry.id)
                        LogEntryRow(
                            entry = entry,
                            isStackExpanded = isExpanded,
                            onToggleStack = {
                                expandedStackIds = if (isExpanded) {
                                    expandedStackIds - entry.id
                                } else {
                                    expandedStackIds + entry.id
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FilterPillChip(
    label: String,
    selected: Boolean,
    accentColor: Color,
    onClick: () -> Unit
) {
    val colors = ZevTheme.colors
    Surface(
        modifier = Modifier
            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = if (selected) accentColor.copy(alpha = 0.16f) else colors.surface,
        border = BorderStroke(1.dp, if (selected) accentColor else colors.border)
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = label,
                fontSize = 12.sp,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                color = if (selected) accentColor else colors.textSecondary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun LogEntryRow(
    entry: LogEntry,
    isStackExpanded: Boolean,
    onToggleStack: () -> Unit
) {
    val colors = ZevTheme.colors
    val levelColor = when (entry.level) {
        LogLevel.ERROR -> colors.red
        LogLevel.WARN -> colors.amber
        LogLevel.INFO -> colors.teal
        LogLevel.DEBUG -> colors.green
        LogLevel.VERBOSE -> colors.textMuted
    }
    val hasStack = !entry.throwable.isNullOrBlank()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(colors.surface)
            .border(
                width = 1.dp,
                color = if (entry.level == LogLevel.ERROR) colors.red.copy(alpha = 0.45f) else colors.border,
                shape = RoundedCornerShape(12.dp)
            )
            .then(
                if (hasStack) Modifier.clickable(onClick = onToggleStack) else Modifier
            )
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ZevStatusBadge(
                label = entry.level.shortTag,
                color = levelColor
            )
            ZevStatusBadge(
                label = entry.category.label,
                color = colors.textSecondary
            )
            Text(
                text = entry.tag,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = FontFamily.Monospace,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = entry.formatTimestamp("HH:mm:ss.SSS"),
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textMuted,
                maxLines = 1
            )
        }

        Text(
            text = entry.message,
            fontSize = 12.sp,
            color = colors.textSecondary,
            lineHeight = 17.sp
        )

        if (hasStack) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = if (isStackExpanded) "Hide stack trace" else "Tap to view stack trace",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = colors.red
                )
                Icon(
                    imageVector = if (isStackExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                    contentDescription = if (isStackExpanded) "Collapse stack trace" else "Expand stack trace",
                    tint = colors.red,
                    modifier = Modifier.size(16.dp)
                )
            }

            AnimatedVisibility(visible = isStackExpanded) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.background)
                        .border(1.dp, colors.red.copy(alpha = 0.35f), RoundedCornerShape(8.dp))
                        .padding(10.dp)
                ) {
                    Text(
                        text = entry.throwable.orEmpty(),
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = colors.red,
                        lineHeight = 15.sp
                    )
                }
            }
        }
    }
}

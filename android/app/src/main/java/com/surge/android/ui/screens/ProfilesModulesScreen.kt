package com.surge.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.util.AtomicFile
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import com.surge.android.core.SurgeRuntimeHolder
import com.surge.android.core.SurgeUiState
import com.surge.android.core.parseModuleArguments
import com.surge.android.ui.components.*
import com.surge.android.ui.theme.SurgeCodeStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.surge_uniffi.FfiProfileSummary
import java.io.File
import java.io.IOException
import java.util.UUID

private enum class ProfileTab(val label: String) {
    PROFILE("配置"), MODULE("模块"), RESOURCES("资源"), JSON("JSON"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProfilesModulesScreen(
    state: SurgeUiState, runtime: SurgeRuntimeHolder, onBack: () -> Unit,
    onBackHandlerChanged: ((() -> Unit)?) -> Unit,
) {
    val context = LocalContext.current
    val action = rememberSurgeAction(runtime)
    val feedback = LocalSurgeFeedback.current
    var tab by rememberSaveable { mutableStateOf(ProfileTab.PROFILE) }
    val profile = state.profile
    val editorFocus = remember { FocusRequester() }
    val draftId = rememberSaveable { UUID.randomUUID().toString() }
    val draft = remember(context, draftId) { ProfileDraftStorage(context.cacheDir, draftId) }
    var savedName by rememberSaveable { mutableStateOf(profile?.name.orEmpty()) }
    var savedText by rememberSaveable(stateSaver = draft.profileBaseline) { mutableStateOf(profile?.rawContent.orEmpty()) }
    var editor by rememberSaveable(stateSaver = draft.editor) { mutableStateOf(TextFieldValue(savedText)) }
    var name by rememberSaveable { mutableStateOf(savedName) }
    var module by rememberSaveable(stateSaver = draft.module) { mutableStateOf("") }
    var savedModule by rememberSaveable(stateSaver = draft.moduleBaseline) { mutableStateOf("") }
    var importTab by rememberSaveable { mutableStateOf(ProfileTab.PROFILE) }
    var onDiscard by remember { mutableStateOf<(() -> Unit)?>(null) }
    val defaults = remember(module) { parseModuleArguments(module) }
    val args = remember(defaults) { mutableStateMapOf<String, String>().apply { putAll(defaults) } }
    val profileDirty = name != savedName || editor.text != savedText
    val isDirty = profileDirty || module != savedModule

    fun useProfile(value: FfiProfileSummary?) {
        val nextName = value?.name.orEmpty()
        val nextText = value?.rawContent.orEmpty()
        if (editor.text != nextText) editor = TextFieldValue(nextText)
        name = nextName
        savedName = nextName
        savedText = nextText
    }

    fun discard() {
        useProfile(profile)
        module = savedModule
    }

    fun confirmDiscard(perform: () -> Unit) {
        if (isDirty) onDiscard = perform else perform()
    }

    LaunchedEffect(profile?.name, profile?.rawContent, isDirty) {
        if (profile != null && !isDirty) useProfile(profile)
    }
    val back by rememberUpdatedState {
        confirmDiscard {
            discard()
            draft.clear()
            onBack()
        }
    }
    BackHandler(enabled = isDirty) { back() }
    DisposableEffect(Unit) {
        onBackHandlerChanged { back() }
        onDispose { onBackHandlerChanged(null) }
    }

    val importFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val destination = importTab
            action("无法读取文件，请选择 UTF-8 文本配置。") {
                val content = withContext(Dispatchers.IO) {
                    requireNotNull(context.contentResolver.openInputStream(uri)).bufferedReader().use { reader ->
                        val text = StringBuilder()
                        val buffer = CharArray(8192)
                        while (true) {
                            val count = reader.read(buffer)
                            if (count < 0) break
                            require(text.length + count <= 2_000_000)
                            text.append(buffer, 0, count)
                        }
                        text.toString()
                    }
                }
                if (destination == ProfileTab.MODULE) {
                    module = content
                } else {
                    discard()
                    editor = TextFieldValue(content)
                }
            }
        }
    }
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SurgeSegmentedControl(ProfileTab.entries, tab, ProfileTab::label) { tab = it }
        if (isDirty) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically) {
                SurgeTag("未保存")
                TextButton({ confirmDiscard(::discard) }) { Text("放弃") }
            }
        }
        LazyColumn(Modifier.weight(1f).imePadding(), contentPadding = PaddingValues(bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            when (tab) {
                ProfileTab.PROFILE -> item {
                    SurgeSection("配置编辑 .conf") {
                        SurgeCard {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                state.profiles.forEach { item ->
                                    FilterChip(item == profile?.name, {
                                        if (item != profile?.name) confirmDiscard {
                                            discard()
                                            action("切换配置失败。") { runtime.switchProfile(item) }
                                        }
                                    }, { Text(item) })
                                }
                            }
                            OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), singleLine = true,
                                label = { Text("配置名称") })
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf("General", "Proxy", "Proxy Group", "Rule", "MITM").forEach { section ->
                                    val start = editor.text.indexOf("[$section]", ignoreCase = true)
                                    if (start >= 0) SuggestionChip({
                                        editor = editor.copy(selection = TextRange(start, start + section.length + 2))
                                        editorFocus.requestFocus()
                                    }, { Text(section) })
                                }
                            }
                            OutlinedTextField(editor, { editor = it },
                                Modifier.fillMaxWidth().heightIn(min = 320.dp, max = 480.dp).focusRequester(editorFocus),
                                label = { Text("配置内容") }, textStyle = SurgeCodeStyle)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(7.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                SurgeButton("导入 .conf") {
                                    confirmDiscard {
                                        importTab = ProfileTab.PROFILE
                                        importFile.launch(arrayOf("*/*"))
                                    }
                                }
                                SurgeButton("保存并应用", name.isNotBlank() && editor.text.isNotBlank(), primary = true) {
                                    val submittedName = name
                                    val submittedText = editor.text
                                    action("配置保存失败，请检查配置名称和语法。") {
                                        val saved = runtime.saveProfile(submittedName.trim(), submittedText)
                                        if (name == submittedName && editor.text == submittedText) {
                                            useProfile(saved)
                                        } else {
                                            savedName = saved.name
                                            savedText = saved.rawContent
                                        }
                                    }
                                }
                            }
                            profile?.diagnostics.orEmpty().forEach { diagnostic ->
                                SecondaryText("${diagnostic.severity} · 第 ${diagnostic.lineNumber} 行 · ${diagnostic.message}")
                            }
                        }
                    }
                }
                ProfileTab.MODULE -> item {
                    SurgeSection("模块 .sgmodule") {
                        SurgeCard {
                            profile?.sgmodules.orEmpty().forEach { item ->
                                Text(item.name, style = MaterialTheme.typography.titleSmall)
                                SecondaryText(item.desc)
                            }
                            OutlinedTextField(module, { module = it }, Modifier.fillMaxWidth().heightIn(min = 160.dp, max = 320.dp),
                                label = { Text("模块内容") }, textStyle = SurgeCodeStyle)
                            defaults.keys.forEach { argument ->
                                OutlinedTextField(args[argument].orEmpty(), { args[argument] = it },
                                    Modifier.fillMaxWidth(), label = { Text(argument) }, singleLine = true)
                            }
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(7.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                SurgeButton("导入 .sgmodule") {
                                    confirmDiscard {
                                        importTab = ProfileTab.MODULE
                                        importFile.launch(arrayOf("*/*"))
                                    }
                                }
                                SurgeButton("应用模块", module.isNotBlank(), primary = true) {
                                    val submittedModule = module
                                    val submittedArgs = args.toMap()
                                    action("无法应用模块，请检查参数和模块格式。") {
                                        runtime.applySgmodule(submittedModule, submittedArgs)
                                        savedModule = submittedModule
                                    }
                                }
                            }
                        }
                    }
                }
                ProfileTab.RESOURCES -> {
                    val resources = state.externalResources?.items.orEmpty()
                    item {
                        SurgeButton("刷新全部资源", state.externalResources?.syncing != true) {
                            action("刷新外部资源失败。") { runtime.refreshExternalResources() }
                        }
                    }
                    if (resources.isEmpty()) item { SurgeEmptyState("暂无外部资源") }
                    items(resources, key = { it.id }) { item ->
                        ExternalResourceCard(item) { action("刷新资源失败。") { runtime.refreshExternalResources(id = item.id) } }
                    }
                }
                ProfileTab.JSON -> item {
                    SurgeSection("sing-box 编译产物 JSON") {
                        if (profile == null) SurgeEmptyState("暂无编译产物")
                        else SurgeCard {
                            SurgeButton("复制 JSON") {
                                context.getSystemService(ClipboardManager::class.java)
                                    .setPrimaryClip(ClipData.newPlainText("sing-box JSON", profile.compiledSingboxJson))
                                feedback("已复制 JSON")
                            }
                            profile.compilerWarnings.forEach { SecondaryText(it) }
                            SelectionContainer { Text(profile.compiledSingboxJson, style = SurgeCodeStyle) }
                        }
                    }
                }
            }
        }
    }
    onDiscard?.let { perform ->
        AlertDialog(onDismissRequest = { onDiscard = null }, title = { Text("放弃未保存修改？") },
            confirmButton = { TextButton({ onDiscard = null; perform() }) { Text("放弃") } },
            dismissButton = { TextButton({ onDiscard = null }) { Text("取消") } })
    }
}

private class ProfileDraftStorage(cacheDir: File, id: String) {
    private val directory = File(cacheDir, "profile-drafts")
    private val profileFile = AtomicFile(File(directory, "$id.profile"))
    private val profileBaselineFile = AtomicFile(File(directory, "$id.profile-base"))
    private val moduleFile = AtomicFile(File(directory, "$id.module"))
    private val moduleBaselineFile = AtomicFile(File(directory, "$id.module-base"))

    val profileBaseline = textSaver(profileBaselineFile)
    val module = textSaver(moduleFile)
    val moduleBaseline = textSaver(moduleBaselineFile)
    val editor = listSaver<TextFieldValue, Any>(
        save = { value ->
            saveText(profileFile, value.text)?.let { listOf(it, value.selection.start, value.selection.end) }.orEmpty()
        },
        restore = { values ->
            if (values.size < 3) return@listSaver null
            restoreText(profileFile, values[0] as String)?.let { text ->
                TextFieldValue(text, TextRange(values[1] as Int, values[2] as Int))
            }
        },
    )

    fun clear() {
        listOf(profileFile, profileBaselineFile, moduleFile, moduleBaselineFile).forEach(AtomicFile::delete)
    }

    private fun textSaver(file: AtomicFile) = Saver<String, String>(
        save = { saveText(file, it) },
        restore = { restoreText(file, it) },
    )

    private fun saveText(file: AtomicFile, text: String): String? {
        // Leave space for the rest of the Activity state in Android's saved-state transaction.
        if (text.length <= 32_768) {
            file.delete()
            return "=$text"
        }
        return try {
            val output = file.startWrite()
            try {
                output.write(text.toByteArray())
                file.finishWrite(output)
            } catch (error: IOException) {
                file.failWrite(output)
                throw error
            }
            "file"
        } catch (_: IOException) {
            null
        }
    }

    private fun restoreText(file: AtomicFile, saved: String): String? =
        if (saved.startsWith("=")) saved.drop(1) else runCatching { file.readFully().decodeToString() }.getOrNull()
}

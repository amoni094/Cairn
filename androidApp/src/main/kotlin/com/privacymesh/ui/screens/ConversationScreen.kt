package com.privacymesh.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.core.messaging.MessageRepository
import com.privacymesh.ui.components.MessageBubble
import com.privacymesh.viewmodel.ConversationViewModel

/** Timeline + composer; overlays [RouteApprovalScreen] when a proposal is pending. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationScreen(
    conversationId: Long,
    onBack: () -> Unit,
    vm: ConversationViewModel = hiltViewModel(),
) {
    LaunchedEffect(conversationId) { vm.bind(conversationId) }
    val messages by vm.timeline.collectAsStateWithLifecycle()
    val error by vm.error.collectAsStateWithLifecycle()
    val proposal by vm.pendingProposal.collectAsStateWithLifecycle()
    var draft by rememberSaveable { mutableStateOf("") }
    fun submit() {
        vm.send(draft)
        draft = ""
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.messages_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
                items(messages, key = { it.id }) { m ->
                    MessageBubble(
                        message = m,
                        outbound = m.status != MessageRepository.STATUS_RECEIVED,
                    )
                }
            }
            error?.let { Text(it, modifier = Modifier.padding(8.dp), color = Color.Red) }
            Row(Modifier.fillMaxWidth().padding(8.dp)) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text(stringResource(R.string.conversation_hint)) },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { submit() }),
                )
                IconButton(onClick = { submit() }) {
                    Icon(Icons.AutoMirrored.Outlined.Send, contentDescription = stringResource(R.string.send))
                }
            }
        }
    }
    proposal?.let { pending ->
        RouteApprovalScreen(
            proposal = pending,
            onSendNow = { vm.resolveProposal(true) },
            onQueue = { vm.resolveProposal(false) },
        )
    }
}

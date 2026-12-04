package com.privacymesh.desktop.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.Button
import androidx.compose.material.Text
import androidx.compose.material.TextField
import androidx.compose.material.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.messaging.MessageRepository
import kotlinx.coroutines.launch
import org.koin.core.context.GlobalContext

@Composable
fun ConversationScreen(
    conversationId: Long,
    onBack: () -> Unit,
) {
    val koin = GlobalContext.get()
    val messages = remember { koin.get<MessageRepository>() }
    val drafts = remember { koin.get<DraftQueue>() }
    val list by messages.observe(conversationId).collectAsState(initial = emptyList())
    var draft by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()

    Column(Modifier.fillMaxSize()) {
        TopAppBar(title = { Text("Conversation") })
        Button(onClick = onBack, modifier = Modifier.padding(8.dp)) { Text("Back") }
        LazyColumn(Modifier.weight(1f)) {
            items(list, key = { it.id }) { msg ->
                Text(
                    text = if (msg.status == "queued") "[queued]" else "[${msg.status}]",
                    modifier = Modifier.padding(8.dp),
                )
            }
        }
        TextField(value = draft, onValueChange = { draft = it }, label = { Text("Message") })
        Button(
            onClick = {
                val text = draft
                draft = ""
                scope.launch {
                    drafts.enqueue(
                        DraftQueue.Draft(
                            conversationId = conversationId,
                            plaintext = text.encodeToByteArray(),
                        ),
                    )
                }
            },
        ) { Text("Send") }
    }
}

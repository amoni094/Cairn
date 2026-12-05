package com.privacymesh.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.messaging.MessageRepository
import com.privacymesh.ui.theme.MeshSurfaceHigh
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Sealed-payload bubble; never renders plaintext. */
@Composable
fun MessageBubble(
    message: MessageEntity,
    outbound: Boolean,
    modifier: Modifier = Modifier,
) {
    val time = remember(message.timestamp) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(message.timestamp))
    }
    Row(
        modifier = modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
        horizontalArrangement = if (outbound) Arrangement.End else Arrangement.Start,
    ) {
        Surface(
            color = if (outbound) MaterialTheme.colorScheme.primary.copy(alpha = 0.2f) else MeshSurfaceHigh,
            shape = RoundedCornerShape(12.dp),
        ) {
            Column(Modifier.padding(12.dp)) {
                Text(
                    text = sealedHint(message),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "$time · ${message.status}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private fun sealedHint(message: MessageEntity): String {
    return if (message.status == MessageRepository.STATUS_RECEIVED) {
        "Sealed LXMF · ${message.content.size} B"
    } else {
        "Sealed outbound · ${message.routingProfile.displayName}"
    }
}

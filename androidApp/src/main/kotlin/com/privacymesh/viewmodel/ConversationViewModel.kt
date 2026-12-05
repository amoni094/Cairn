package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.messaging.ConversationManager
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.messaging.MessageRepository
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RouteProposal
import com.privacymesh.core.util.AppResult
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Timeline, draft enqueue, and live [RouteProposal] for one conversation. */
@HiltViewModel
class ConversationViewModel @Inject constructor(
    private val messages: MessageRepository,
    @Suppress("unused") conversations: ConversationManager,
    private val drafts: DraftQueue,
    private val pathSelector: PathSelector,
) : ViewModel() {
    private val conversationId = MutableStateFlow(0L)
    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()
    private val _pendingProposal = MutableStateFlow<RouteProposal?>(null)
    val pendingProposal: StateFlow<RouteProposal?> = _pendingProposal.asStateFlow()

    init {
        viewModelScope.launch {
            pathSelector.routeProposalFlow.collect { proposal ->
                _pendingProposal.value = proposal
            }
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    val timeline: StateFlow<List<MessageEntity>> = conversationId.flatMapLatest { id ->
        if (id == 0L) flowOf(emptyList()) else messages.observe(id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    fun bind(id: Long) {
        conversationId.value = id
    }

    fun send(text: String) {
        val id = conversationId.value
        if (id == 0L || text.isBlank()) return
        viewModelScope.launch {
            when (val r = drafts.enqueue(DraftQueue.Draft(id, text.toByteArray()))) {
                is AppResult.Success -> _error.value = null
                is AppResult.Failure -> _error.value = r.message
            }
        }
    }

    /**
     * Completes the pending [RouteProposal]. true sends, false queues.
     * Does not expose hop peer identities.
     */
    fun resolveProposal(sendNow: Boolean) {
        val proposal = _pendingProposal.value ?: return
        proposal.approval.complete(sendNow)
        _pendingProposal.value = null
    }
}

package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.messaging.ConversationManager
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.ConnectionState
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.RoutingProfile
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn

/** Home dashboard: routing profile, bearer state, recent conversations. */
@HiltViewModel
class HomeViewModel @Inject constructor(
    conversations: ConversationManager,
    preferences: MeshPreferences,
    bearers: BearerManager,
) : ViewModel() {
    val profile: StateFlow<RoutingProfile> = preferences.profileFlow.hot(RoutingProfile.MAX_PRIVACY)
    val connection: StateFlow<ConnectionState> = bearers.state.hot(ConnectionState.SEARCHING)
    val conversationsFlow: StateFlow<List<ConversationEntity>> = conversations.observeAll().hot(emptyList())

    private fun <T> Flow<T>.hot(initial: T): StateFlow<T> =
        stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), initial)
}

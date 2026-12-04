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
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn

data class HomeUiState(
    val profile: RoutingProfile = RoutingProfile.MAX_PRIVACY,
    val connection: ConnectionState = ConnectionState.SEARCHING,
    val conversations: List<ConversationEntity> = emptyList(),
)

@HiltViewModel
class HomeViewModel @Inject constructor(
    conversations: ConversationManager,
    preferences: MeshPreferences,
    bearers: BearerManager,
) : ViewModel() {
    val profile: StateFlow<RoutingProfile> = preferences.profileFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        RoutingProfile.MAX_PRIVACY,
    )
    val connection: StateFlow<ConnectionState> = bearers.state.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        ConnectionState.SEARCHING,
    )
    val conversationsFlow: StateFlow<List<ConversationEntity>> = conversations.observeAll().stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        emptyList(),
    )
}

package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.sos.SosManager
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Hold-to-confirm SOS; auto-cancels an active burst after [AUTO_CANCEL_MS]. */
@HiltViewModel
class SosViewModel @Inject constructor(
    private val sos: SosManager,
    private val keys: KeyManager,
) : ViewModel() {
    val state: StateFlow<SosManager.State> = sos.state.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        SosManager.State(),
    )

    private var autoCancel: Job? = null

    fun beginHold() = sos.beginHold()
    fun updateHold(ms: Int) = sos.updateHold(ms)
    fun cancelHold() = sos.cancelHold()
    fun cancelActive() {
        autoCancel?.cancel()
        sos.cancelActive()
    }

    fun confirm() {
        if (!sos.state.value.awaitingConfirm) return
        viewModelScope.launch {
            val id = when (val r = keys.meshId()) {
                is AppResult.Success -> r.value
                is AppResult.Failure -> {
                    sos.cancelHold()
                    return@launch
                }
            }
            try {
                when (sos.confirmAndStart(id)) {
                    is AppResult.Success -> {
                        autoCancel?.cancel()
                        autoCancel = viewModelScope.launch {
                            delay(AUTO_CANCEL_MS)
                            sos.cancelActive()
                        }
                    }
                    is AppResult.Failure -> sos.cancelActive()
                }
            } finally {
                id.wipe()
            }
        }
    }

    companion object {
        private const val AUTO_CANCEL_MS = 60_000L
    }
}

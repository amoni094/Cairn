package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.sos.SosManager
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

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

    fun beginHold() = sos.beginHold()
    fun updateHold(ms: Int) = sos.updateHold(ms)
    fun cancelHold() = sos.cancelHold()
    fun cancelActive() = sos.cancelActive()

    fun confirm() {
        viewModelScope.launch {
            val id = when (val r = keys.meshId()) {
                is AppResult.Success -> r.value
                is AppResult.Failure -> return@launch
            }
            try {
                sos.confirmAndStart(id)
            } finally {
                id.wipe()
            }
        }
    }
}

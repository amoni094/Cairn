package com.privacymesh.ui.components

import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.privacymesh.R
import com.privacymesh.ui.theme.MeshDanger

/**
 * Long-press SOS control. Hold handling is owned by the ViewModel; this
 * composable only reports press start/end.
 */
@Composable
fun SOSButton(
    onPressStart: () -> Unit,
    onPressEnd: () -> Unit,
    onActivate: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = MeshDanger,
        shape = CircleShape,
        modifier = modifier
            .size(64.dp)
            .pointerInput(Unit) {
                detectTapGestures(
                    onLongPress = { onActivate() },
                    onPress = {
                        onPressStart()
                        tryAwaitRelease()
                        onPressEnd()
                    },
                )
            },
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                painter = painterResource(R.drawable.ic_sos),
                contentDescription = stringResource(R.string.sos_title),
            )
        }
    }
}

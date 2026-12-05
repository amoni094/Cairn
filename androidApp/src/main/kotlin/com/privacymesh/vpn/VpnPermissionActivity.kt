package com.privacymesh.vpn

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.privacymesh.R

/**
 * One-shot host for [VpnService.prepare]. Always-on / consent UI is a system
 * activity; this screen only launches it and starts [MeshVpnService] on OK.
 */
class VpnPermissionActivity : ComponentActivity() {

    private val prepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            MeshVpnService.start(this)
        } else {
            VpnStateStore.write(this, VpnState.DISCONNECTED)
            Toast.makeText(this, R.string.vpn_permission_denied, Toast.LENGTH_SHORT).show()
        }
        finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            prepareLauncher.launch(prepare)
        } else {
            MeshVpnService.start(this)
            finish()
        }
    }
}

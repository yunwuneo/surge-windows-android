package com.surge.android.tile

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.os.Bundle
import com.surge.android.MainActivity

class VpnTileEntryActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            val token = vpnTileLaunch.issueToken(intent?.flags ?: 0) ?: return
            startActivity(
                Intent.makeMainActivity(ComponentName(this, MainActivity::class.java))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    .putExtra(EXTRA_VPN_TILE_TOKEN, token),
            )
        } finally {
            finish()
        }
    }
}

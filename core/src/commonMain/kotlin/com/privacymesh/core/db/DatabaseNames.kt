package com.privacymesh.core.db

/** Shared on-disk names. Never change without a migration. */
object DatabaseNames {
    const val FILE = "privacymesh.db"
    const val TABLE_CONVERSATIONS = "conversations"
    const val TABLE_MESSAGES = "messages"
    const val TABLE_PEERS = "peers"
    const val TABLE_REPLAY_TAGS = "replay_tags"
}

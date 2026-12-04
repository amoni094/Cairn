package com.privacymesh.core.db.room

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.privacymesh.core.db.entities.ReplayTagEntity

@Entity(tableName = "replay_tags", indices = [Index(value = ["tag_hash"], unique = true)])
data class RoomReplayTag(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "tag_hash") val tagHash: ByteArray,
    val epoch: Long,
    @ColumnInfo(name = "inserted_at") val insertedAt: Long,
) {
    fun toCommon(): ReplayTagEntity = ReplayTagEntity(
        id = id,
        tagHash = tagHash,
        epoch = epoch,
        insertedAt = insertedAt,
    )

    companion object {
        fun from(entity: ReplayTagEntity): RoomReplayTag = RoomReplayTag(
            id = entity.id,
            tagHash = entity.tagHash,
            epoch = entity.epoch,
            insertedAt = entity.insertedAt,
        )
    }
}

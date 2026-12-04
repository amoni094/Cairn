package com.privacymesh.core.db.room

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.privacymesh.core.db.entities.PeerEntity

@Entity(tableName = "peers", indices = [Index(value = ["mesh_id"], unique = true)])
data class RoomPeer(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "mesh_id") val meshId: ByteArray,
    @ColumnInfo(name = "display_name") val displayName: String,
    @ColumnInfo(name = "is_mix_capable") val isMixCapable: Boolean,
    @ColumnInfo(name = "is_internet_capable") val isInternetCapable: Boolean,
    @ColumnInfo(name = "compellability_score") val compellabilityScore: Double,
    @ColumnInfo(name = "last_seen") val lastSeen: Long,
) {
    fun toCommon(): PeerEntity = PeerEntity(
        id = id,
        meshId = meshId,
        displayName = displayName,
        isMixCapable = isMixCapable,
        isInternetCapable = isInternetCapable,
        compellabilityScore = compellabilityScore,
        lastSeen = lastSeen,
    )

    companion object {
        fun from(entity: PeerEntity): RoomPeer = RoomPeer(
            id = entity.id,
            meshId = entity.meshId,
            displayName = entity.displayName,
            isMixCapable = entity.isMixCapable,
            isInternetCapable = entity.isInternetCapable,
            compellabilityScore = entity.compellabilityScore,
            lastSeen = entity.lastSeen,
        )
    }
}

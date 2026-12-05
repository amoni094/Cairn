package com.privacymesh.core.db

import androidx.room.TypeConverter
import com.privacymesh.core.routing.RoutingProfile

/** Room converter for optional routing profile names. */
class ProfileConverters {
    @TypeConverter
    fun toName(profile: RoutingProfile?): String? = profile?.name

    @TypeConverter
    fun fromName(name: String?): RoutingProfile? =
        name?.let { runCatching { RoutingProfile.valueOf(it) }.getOrNull() }
}

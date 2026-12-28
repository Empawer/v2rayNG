package com.v2ray.ang.ui.mobile.server

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.v2ray.ang.R
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.wgcore.WgOptions

/** Settings of our WireGuard core on the profile page: each feature has its own checkbox. */
@Composable
fun WgOptionsSection(text: String, onChange: (String) -> Unit) {
    val values = WgOptions.decode(text)
    fun set(key: String, value: String) = onChange(WgOptions.with(text, key, value).orEmpty())

    @Composable
    fun fields(keys: List<String>) = keys.forEach { key ->
        FormTextField(key, values.getValue(key), { set(key, it) })
    }

    @Composable
    fun group(switch: String, title: Int, keys: List<String>) {
        val checked = values[switch] == "1"
        Row(
            Modifier
                .fillMaxWidth()
                .toggleable(checked, role = Role.Checkbox) { set(switch, if (it) "1" else "0") }
                .padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(checked = checked, onCheckedChange = null)
            Text(stringResource(title), Modifier.padding(start = 12.dp), style = MaterialTheme.typography.titleSmall)
        }
        if (checked) fields(keys)
    }

    group("decoy", R.string.wg_group_decoy, WgOptions.decoyKeys)
    group("fast", R.string.wg_group_fast, WgOptions.fastKeys)
    group("amnezia", R.string.wg_group_amnezia, WgOptions.amneziaKeys)
    Text(stringResource(R.string.wg_group_general), style = MaterialTheme.typography.titleSmall)
    fields(WgOptions.generalKeys)
}

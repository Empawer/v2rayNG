package android.util
object Base64 { const val DEFAULT = 0; fun decode(s: String, f: Int): ByteArray = java.util.Base64.getDecoder().decode(s) }

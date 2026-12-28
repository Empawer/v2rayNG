package android.os
class ParcelFileDescriptor { val fileDescriptor = java.io.FileDescriptor(); fun close() {}
    companion object { fun fromSocket(s: java.net.Socket) = ParcelFileDescriptor() } }

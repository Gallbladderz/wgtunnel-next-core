package com.wgtunnel.backend

internal interface SocketProtector {
    fun bypass(fd: Int): Int

    fun protectRouted(fd: Int): Int

    fun allowRoutedUnderlay(): Int
}

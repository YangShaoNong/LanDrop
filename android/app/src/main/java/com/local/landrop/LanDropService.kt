package com.local.landrop

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicInteger

/** Keeps discovery, the embedded HTTP server and transfers alive in the background. */
class LanDropService : Service() {
    companion object {
        const val CHANNEL_ID = "landrop_transfer"
        const val DONE_CHANNEL_ID = "landrop_transfer_done"
        const val NOTIFICATION_ID = 1001
        private val nextDoneId = AtomicInteger(2000)

        fun ensureDoneChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val manager = context.getSystemService(NotificationManager::class.java) ?: return
                val doneChannel = NotificationChannel(
                    DONE_CHANNEL_ID,
                    "接收完成与消息",
                    NotificationManager.IMPORTANCE_DEFAULT,
                ).apply {
                    description = "收到新文字消息或文件接收完成时提醒"
                }
                manager.createNotificationChannel(doneChannel)
            }
        }

        fun notifyReceived(context: Context, title: String, body: String) {
            if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val manager = context.getSystemService(NotificationManager::class.java) ?: return
            ensureDoneChannel(context)
            val open = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            val pending = PendingIntent.getActivity(
                context, nextDoneId.get(), open,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Notification.Builder(context, DONE_CHANNEL_ID)
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(context)
            }
            val n = builder
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(title)
                .setContentText(body.take(120))
                .setContentIntent(pending)
                .setAutoCancel(true)
                .build()
            runCatching { manager.notify(nextDoneId.incrementAndGet(), n) }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "局域网传输",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "LanDrop 在后台接收文件、发现附近设备"
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
            ensureDoneChannel(this)
        }
        try {
            startForeground(NOTIFICATION_ID, buildNotification())
        } catch (_: IllegalStateException) {
            // Android 15 may refuse foreground promotion after the dataSync quota.
            stopSelf()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        LanDropEngine.get(applicationContext).pauseNetworking()
    }

    private fun buildNotification(): Notification {
        val open = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val pending = PendingIntent.getActivity(
            this, 0, open,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("LanDrop 正在局域网待命")
            .setContentText("打开 LanDrop，与附近的电脑直接互传文件")
            .setContentIntent(pending)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setShowWhen(false)
            .build()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}

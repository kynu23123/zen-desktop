package org.zenfork.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import com.wireguard.android.backend.Tunnel;

import java.io.IOException;

public final class LocalTestVpnService extends VpnService {
    private static final String CHANNEL = "local_vpn_test";
    private ParcelFileDescriptor tunnel;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (tunnel != null) return START_NOT_STICKY;
        try {
            tunnel = new Builder().setSession(getString(R.string.local_test))
                    .addAllowedApplication(getPackageName())
                    .addAddress("192.0.2.2", 32)
                    .addRoute("192.0.2.1", 32)
                    .allowFamily(OsConstants.AF_INET6)
                    .establish();
            if (tunnel == null) {
                session().finishLocal(Tunnel.State.DOWN, R.string.vpn_error);
                stopSelf();
                return START_NOT_STICKY;
            }
            getSystemService(NotificationManager.class).createNotificationChannel(
                    new NotificationChannel(CHANNEL, getString(R.string.local_test), NotificationManager.IMPORTANCE_LOW));
            startForeground(1, new Notification.Builder(this, CHANNEL)
                    .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                    .setContentTitle(getString(R.string.local_test))
                    .setContentText(getString(R.string.local_test_message))
                    .setOngoing(true)
                    .build());
            session().finishLocal(Tunnel.State.UP, R.string.local_test_message);
        } catch (RuntimeException | PackageManager.NameNotFoundException e) {
            closeTunnel();
            session().finishLocal(Tunnel.State.DOWN, R.string.vpn_error);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() {
        stopSelf();
    }

    @Override public void onDestroy() {
        if (tunnel != null) {
            closeTunnel();
            session().finishLocal(Tunnel.State.DOWN, 0);
        }
        super.onDestroy();
    }

    private void closeTunnel() {
        if (tunnel == null) return;
        try {
            tunnel.close();
        } catch (IOException ignored) {
        } finally {
            tunnel = null;
        }
    }

    private VpnSession session() {
        return ((ZenApplication) getApplication()).vpn();
    }
}

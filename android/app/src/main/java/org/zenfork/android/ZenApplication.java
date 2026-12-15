package org.zenfork.android;

import android.app.Application;

public final class ZenApplication extends Application {
    private VpnSession session;

    VpnSession vpn() {
        if (session == null) {
            session = new VpnSession(this);
        }
        return session;
    }
}

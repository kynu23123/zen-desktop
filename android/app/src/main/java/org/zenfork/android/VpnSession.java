package org.zenfork.android;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class VpnSession implements Tunnel {
    private static final int MAX_PROFILE_BYTES = 64 * 1024;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final GoBackend backend;
    private Config profile;
    private State state = State.DOWN;
    private boolean busy;
    private int message;
    private Runnable listener;

    VpnSession(Context context) {
        backend = new GoBackend(context);
    }

    static Config parseProfile(InputStream in) throws IOException, com.wireguard.config.BadConfigException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        for (int size; (size = in.read(chunk)) != -1;) {
            if (raw.size() + size > MAX_PROFILE_BYTES) {
                throw new IOException("VPN profile exceeds the size limit");
            }
            raw.write(chunk, 0, size);
        }
        Config config = Config.parse(new ByteArrayInputStream(raw.toByteArray()));
        var network = config.getInterface();
        if (config.getPeers().size() != 1 || network.getDnsServers().isEmpty()
                || !network.getIncludedApplications().isEmpty() || !network.getExcludedApplications().isEmpty()
                || !network.getDnsSearchDomains().isEmpty()
                || network.getAddresses().stream().noneMatch(a -> a.getAddress() instanceof Inet4Address)
                || network.getAddresses().stream().noneMatch(a -> a.getAddress() instanceof Inet6Address)
                || network.getDnsServers().stream().anyMatch(a -> a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isMulticastAddress())) {
            throw new IllegalArgumentException("VPN profile must specify IPv4, IPv6, one peer, and an explicit DNS server");
        }
        var peer = config.getPeers().get(0);
        var routes = peer.getAllowedIps();
        if (peer.getEndpoint().isEmpty()
                || routes.stream().noneMatch(r -> r.getMask() == 0 && r.getAddress().isAnyLocalAddress() && r.getAddress() instanceof Inet4Address)
                || routes.stream().noneMatch(r -> r.getMask() == 0 && r.getAddress().isAnyLocalAddress() && r.getAddress() instanceof Inet6Address)) {
            throw new IllegalArgumentException("VPN profile must include both default routes and a gateway");
        }
        return config;
    }

    void installProfile(Config config) {
        if (busy || state == State.UP) return;
        profile = config;
        message = 0;
        notifyListener();
    }

    void setListener(Runnable listener) {
        this.listener = listener;
    }

    boolean canImport() { return !busy && state == State.DOWN; }
    boolean canConnect() { return canImport() && profile != null; }
    boolean canDisconnect() { return !busy && state == State.UP; }
    int status() {
        if (busy) return state == State.UP ? R.string.stopping : R.string.starting;
        if (message != 0) return message;
        if (state == State.UP) return R.string.enabled;
        return profile == null ? R.string.no_profile : R.string.ready;
    }

    void report(int message) {
        this.message = message;
        notifyListener();
    }

    void changeState(State desired) {
        if (desired == State.UP ? !canConnect() : !canDisconnect()) return;
        busy = true;
        message = 0;
        Config selected = profile;
        notifyListener();
        worker.execute(() -> {
            State actual;
            int problem = 0;
            try {
                actual = backend.setState(this, desired, desired == State.UP ? selected : null);
            } catch (Exception e) {
                actual = backend.getState(this);
                problem = R.string.vpn_error;
            }
            State result = actual;
            int status = problem;
            main.post(() -> {
                state = result;
                message = status;
                busy = false;
                notifyListener();
            });
        });
    }

    @Override public String getName() { return "Zen"; }

    @Override public void onStateChange(State newState) {
        main.post(() -> {
            state = newState;
            notifyListener();
        });
    }

    private void notifyListener() {
        if (listener != null) listener.run();
    }
}

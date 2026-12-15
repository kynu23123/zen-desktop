package org.zenfork.android;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Bundle;
import android.view.ViewGroup;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import com.wireguard.android.backend.Tunnel;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;

public final class MainActivity extends Activity {
    private static final int APPROVE_VPN = 1;
    private static final String PAGE = "https://zen.invalid/";
    private static final String TOGGLE = PAGE + "toggle";
    private VpnSession vpn;
    private WebView screen;
    private boolean awaitingPermission;

    @SuppressLint("SetJavaScriptEnabled")
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        vpn = ((ZenApplication) getApplication()).vpn();
        awaitingPermission = state != null && state.getBoolean("awaitingPermission");
        screen = new WebView(this);
        screen.setId(R.id.connect_screen);
        screen.setBackgroundColor(Color.BLACK);
        var settings = screen.getSettings();
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setJavaScriptEnabled(true);
        screen.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (request.isForMainFrame() && TOGGLE.equals(request.getUrl().toString())) toggle();
                return true;
            }

            @Override public void onPageFinished(WebView view, String url) {
                if (PAGE.equals(url)) refresh();
            }
        });
        setContentView(screen);
        try (var html = new BufferedReader(new InputStreamReader(getAssets().open("connect.html"), StandardCharsets.UTF_8))) {
            screen.loadDataWithBaseURL(PAGE, html.lines().collect(Collectors.joining("\n")),
                    "text/html", null, PAGE);
        } catch (IOException e) {
            throw new IllegalStateException("Read the bundled Connect screen", e);
        }
    }

    @Override protected void onStart() {
        super.onStart();
        vpn.setListener(this::refresh);
        refresh();
    }

    @Override protected void onStop() {
        vpn.setListener(null);
        super.onStop();
    }

    @Override protected void onDestroy() {
        if (screen.getParent() instanceof ViewGroup parent) parent.removeView(screen);
        screen.destroy();
        super.onDestroy();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("awaitingPermission", awaitingPermission);
        super.onSaveInstanceState(state);
    }

    private void toggle() {
        if (awaitingPermission || vpn.isBusy()) return;
        if (vpn.isActive()) {
            vpn.changeState(Tunnel.State.DOWN);
            return;
        }
        try {
            Intent permission = VpnService.prepare(this);
            if (permission == null) {
                vpn.changeState(Tunnel.State.UP);
                return;
            }
            awaitingPermission = true;
            refresh();
            startActivityForResult(permission, APPROVE_VPN);
        } catch (RuntimeException e) {
            awaitingPermission = false;
            vpn.report(R.string.vpn_error);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != APPROVE_VPN) return;
        awaitingPermission = false;
        if (result == RESULT_OK) vpn.changeState(Tunnel.State.UP);
        else vpn.report(R.string.permission_denied);
    }

    private void refresh() {
        boolean busy = vpn.isBusy() || awaitingPermission;
        int label = busy
                ? (vpn.isActive() ? R.string.stopping : R.string.starting)
                : (vpn.isActive() ? R.string.disconnect : R.string.connect);
        screen.evaluateJavascript("if (typeof showConnectionState === 'function') showConnectionState("
                + JSONObject.quote(getString(label)) + ", " + busy + ")", null);
        int message = vpn.takeMessage();
        if (message != 0) Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }
}

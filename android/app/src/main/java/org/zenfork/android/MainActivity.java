package org.zenfork.android;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.BadConfigException;

import java.io.IOException;
import java.io.InputStream;

public final class MainActivity extends Activity {
    private static final int IMPORT_PROFILE = 1;
    private static final int APPROVE_VPN = 2;
    private VpnSession vpn;
    private Button importButton;
    private Button connectButton;
    private Button disconnectButton;
    private TextView status;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        vpn = ((ZenApplication) getApplication()).vpn();

        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding, padding, padding);
        scroll.setFitsSystemWindows(true);
        scroll.addView(content);
        setContentView(scroll);

        TextView title = new TextView(this);
        title.setText(R.string.title);
        title.setTextSize(28);
        content.addView(title);
        TextView introduction = new TextView(this);
        introduction.setText(R.string.intro);
        introduction.setPadding(0, padding / 2, 0, padding);
        content.addView(introduction);
        status = new TextView(this);
        status.setId(R.id.vpn_status);
        status.setAccessibilityLiveRegion(TextView.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(status);
        importButton = button(content, R.string.choose_profile, this::chooseProfile);
        connectButton = button(content, R.string.connect, this::requestVpn);
        connectButton.setId(R.id.connect_button);
        disconnectButton = button(content, R.string.disconnect, () -> vpn.changeState(Tunnel.State.DOWN));
        disconnectButton.setId(R.id.disconnect_button);
        refresh();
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

    private Button button(LinearLayout parent, int text, Runnable action) {
        Button button = new Button(this);
        button.setText(text);
        button.setOnClickListener(view -> action.run());
        parent.addView(button);
        return button;
    }

    private void chooseProfile() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        startActivityForResult(picker, IMPORT_PROFILE);
    }

    private void requestVpn() {
        try {
            Intent permission = VpnService.prepare(this);
            if (permission == null) vpn.changeState(Tunnel.State.UP);
            else startActivityForResult(permission, APPROVE_VPN);
        } catch (RuntimeException e) {
            vpn.report(R.string.vpn_error);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == APPROVE_VPN) {
            if (result == RESULT_OK) vpn.changeState(Tunnel.State.UP);
            else vpn.report(R.string.permission_denied);
        } else if (request == IMPORT_PROFILE && result == RESULT_OK && data != null && data.getData() != null) {
            try (InputStream file = getContentResolver().openInputStream(data.getData())) {
                if (file == null) throw new IOException("No file returned");
                vpn.installProfile(VpnSession.parseProfile(file));
            } catch (IOException e) {
                vpn.report(R.string.file_error);
            } catch (BadConfigException | IllegalArgumentException e) {
                vpn.report(R.string.unsupported_profile);
            }
        }
    }

    private void refresh() {
        status.setText(vpn.status());
        importButton.setEnabled(vpn.canImport());
        connectButton.setEnabled(vpn.canConnect());
        disconnectButton.setEnabled(vpn.canDisconnect());
    }
}

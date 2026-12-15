package org.zenfork.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.SystemClock;
import android.util.Base64;
import android.widget.Button;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;

import com.wireguard.config.Config;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

@RunWith(AndroidJUnit4.class)
public class VpnIntegrationTest {
    private static final int PROBE_PORT = 18081;
    private static final String REPLY = "through-zen";

    @Test public void tunnelsDefaultRoutesAndFiltersDns() throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        Context context = instrumentation.getTargetContext();
        UiDevice device = UiDevice.getInstance(instrumentation);
        String encoded = InstrumentationRegistry.getArguments().getString("vpn_profile");
        assertNotNull("a temporary test gateway config is required", encoded);
        Config profile = VpnSession.parseProfile(new ByteArrayInputStream(Base64.decode(encoded, Base64.DEFAULT)));

        try (var scenario = ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(activity -> ((ZenApplication) activity.getApplication()).vpn().installProfile(profile));
            assertFalse("the egress fixture should not recognize traffic before connection", probe("198.51.100.80", 1000));

            boolean needsConsent = VpnService.prepare(context) != null;
            click(scenario, R.id.connect_button);
            if (needsConsent) {
                UiObject2 consent = device.wait(Until.findObject(By.res("android", "button1")), 10000);
                assertNotNull("Android's VPN approval prompt was not found. Foreground package: "
                        + device.getCurrentPackageName(), consent);
                consent.click();
            }
            waitFor("Android reports the VPN transport", () -> activeVpn(context));
            waitFor("IPv4 fixture recognized the tunnel source address", () -> probe("198.51.100.80", 1700));
            waitFor("IPv6 fixture recognized the tunnel source address", () -> probe("2001:db8:73::80", 1700));
            var records = InetAddress.getAllByName("allowed.zen.test");
            assertTrue("Zen DNS returned the fixture IPv4 record", Arrays.stream(records)
                    .anyMatch(address -> "198.51.100.80".equals(address.getHostAddress())));
            try {
                InetAddress.getAllByName("ads.zen.test");
                throw new AssertionError("Zen DNS allowed the blocked domain");
            } catch (UnknownHostException expected) {
                // The gateway also checks that Zen returned NXDOMAIN without forwarding this name.
            }

            click(scenario, R.id.disconnect_button);
            waitFor("Android removed the VPN transport", () -> !activeVpn(context));
            assertFalse("the egress fixture still recognized a tunnel source after disconnecting", probe("198.51.100.80", 1000));
        }
    }

    private static void click(ActivityScenario<MainActivity> scenario, int id) {
        scenario.onActivity(activity -> {
            Button button = activity.findViewById(id);
            assertTrue("button not enabled: " + activity.getResources().getResourceEntryName(id), button.isEnabled());
            assertTrue("the button should have a click listener", button.performClick());
        });
    }

    private static boolean activeVpn(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        NetworkCapabilities caps = network == null ? null : manager.getNetworkCapabilities(network);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private static boolean probe(String address, int timeout) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, PROBE_PORT), timeout);
            socket.setSoTimeout(timeout);
            byte[] body = new byte[REPLY.length()];
            new java.io.DataInputStream(socket.getInputStream()).readFully(body);
            return REPLY.equals(new String(body, StandardCharsets.US_ASCII));
        } catch (IOException e) {
            return false;
        }
    }

    private static void waitFor(String description, BooleanSupplier ready) {
        long deadline = SystemClock.elapsedRealtime() + 20000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (ready.getAsBoolean()) return;
            SystemClock.sleep(250);
        }
        assertEquals(description, true, ready.getAsBoolean());
    }
}

package org.zenfork.android;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.UiAutomation;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Base64;
import android.webkit.WebView;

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

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

@RunWith(AndroidJUnit4.class)
public class VpnIntegrationTest {
    private static final int PROBE_PORT = 18081;

    @Test public void connectsLocallyAndThroughTheTestGateway() throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        Context context = instrumentation.getTargetContext();
        UiDevice device = UiDevice.getInstance(instrumentation);
        String encoded = InstrumentationRegistry.getArguments().getString("vpn_profile");
        assertNotNull("a temporary test gateway config is required", encoded);
        Config profile = VpnSession.parseProfile(new ByteArrayInputStream(Base64.decode(encoded, Base64.DEFAULT)));

        try (var scenario = ActivityScenario.launch(MainActivity.class)) {
            waitFor("the only control is the Connect button on black", () -> "true".equals(script(scenario,
                    "document.querySelectorAll('button').length === 1 && "
                            + "document.getElementById('connect').textContent === 'Connect' && "
                            + "getComputedStyle(document.documentElement).backgroundColor === 'rgb(0, 0, 0)'")));
            var screenshot = new File(context.getCacheDir(), "zen-preview.png");
            waitFor("the Connect button is visible against black", () -> captureScreen(instrumentation.getUiAutomation(), screenshot));
            waitFor("the emulator can reach the ordinary route fixture", () -> ordinaryRouteWorks(instrumentation.getUiAutomation()));

            boolean needsConsent = VpnService.prepare(context) != null;
            click(scenario);
            if (needsConsent) {
                UiObject2 consent = device.wait(Until.findObject(By.res("android", "button1")), 10000);
                assertNotNull("Android's VPN approval prompt was not found. Foreground package: "
                        + device.getCurrentPackageName(), consent);
                consent.click();
            }
            waitFor("Android reports the local VPN transport", () -> activeVpn(context));
            waitForButton(scenario, "Disconnect");
            ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
            var routes = manager.getLinkProperties(manager.getActiveNetwork()).getRoutes();
            assertFalse("the local test should have no default route", routes.stream().anyMatch(RouteInfo::isDefaultRoute));
            waitFor("a non-Zen process still reaches the ordinary route fixture",
                    () -> ordinaryRouteWorks(instrumentation.getUiAutomation()));
            click(scenario);
            waitFor("Android removed the local VPN transport", () -> !activeVpn(context));
            waitForButton(scenario, "Connect");

            scenario.onActivity(activity -> ((ZenApplication) activity.getApplication()).vpn().installProfile(profile));
            assertFalse("the fixture should not recognize traffic before connection", probe("198.51.100.80", "through-zen", 1000));
            click(scenario);
            waitFor("Android reports the WireGuard VPN transport", () -> activeVpn(context));
            waitFor("IPv4 fixture recognized the tunnel address", () -> probe("198.51.100.80", "through-zen", 1700));
            waitFor("IPv6 fixture recognized the tunnel address", () -> probe("2001:db8:73::80", "through-zen", 1700));

            waitForButton(scenario, "Disconnect");
            click(scenario);
            waitFor("Android removed the VPN transport", () -> !activeVpn(context));
            assertFalse("the fixture still recognized a tunnel source after disconnecting",
                    probe("198.51.100.80", "through-zen", 1000));
        }
    }

    private static boolean ordinaryRouteWorks(UiAutomation automation) {
        var connection = automation.executeShellCommand("toybox nc -w 2 10.0.2.2 18081");
        try (var input = new BufferedReader(new InputStreamReader(
                new ParcelFileDescriptor.AutoCloseInputStream(connection), StandardCharsets.US_ASCII))) {
            return "outside-zen".equals(input.readLine());
        } catch (IOException e) {
            return false;
        }
    }

    private static boolean captureScreen(UiAutomation automation, File file) {
        Bitmap screenshot = automation.takeScreenshot();
        if (screenshot == null) return false;
        Bitmap pixels = screenshot.getConfig() == Bitmap.Config.HARDWARE
                ? screenshot.copy(Bitmap.Config.ARGB_8888, false) : screenshot;
        try {
            if (pixels == null) return false;
            int x = pixels.getWidth() / 2;
            int y = pixels.getHeight();
            if (pixels.getPixel(x, y / 4) != Color.BLACK || pixels.getPixel(x, y / 2 + y / 60) == Color.BLACK) return false;
            try (var output = new FileOutputStream(file)) {
                return pixels.compress(Bitmap.CompressFormat.PNG, 100, output);
            }
        } catch (IOException e) {
            throw new AssertionError("Save the emulator screenshot", e);
        } finally {
            if (pixels != null && pixels != screenshot) pixels.recycle();
            screenshot.recycle();
        }
    }

    private static void waitForButton(ActivityScenario<MainActivity> scenario, String label) {
        waitFor("the button reads " + label, () -> "true".equals(script(scenario,
                "document.getElementById('connect').textContent === '" + label + "'"
                        + " && !document.getElementById('connect').disabled")));
    }

    private static void click(ActivityScenario<MainActivity> scenario) {
        assertTrue("the app button accepted the click", "true".equals(script(scenario,
                "(() => { const button = document.getElementById('connect');"
                        + " if (!button || button.disabled) return false; button.click(); return true; })()")));
    }

    private static String script(ActivityScenario<MainActivity> scenario, String expression) {
        var ready = new CountDownLatch(1);
        var result = new AtomicReference<String>();
        scenario.onActivity(activity -> ((WebView) activity.findViewById(R.id.connect_screen))
                .evaluateJavascript(expression, value -> {
                    result.set(value);
                    ready.countDown();
                }));
        try {
            assertTrue("the WebView returned a result", ready.await(5, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
        return result.get();
    }

    private static boolean activeVpn(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        NetworkCapabilities caps = network == null ? null : manager.getNetworkCapabilities(network);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private static boolean probe(String address, String expected, int timeout) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, PROBE_PORT), timeout);
            socket.setSoTimeout(timeout);
            byte[] body = new byte[expected.length()];
            new DataInputStream(socket.getInputStream()).readFully(body);
            return expected.equals(new String(body, StandardCharsets.US_ASCII));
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
        assertTrue(description, ready.getAsBoolean());
    }
}

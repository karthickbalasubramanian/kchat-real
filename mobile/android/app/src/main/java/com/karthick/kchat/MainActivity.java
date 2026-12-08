package com.karthick.kchat;

import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.WebView;

import org.json.JSONObject;

import com.getcapacitor.BridgeActivity;
import com.getcapacitor.WebViewListener;

/**
 * Kchat (username identity, end-to-end encrypted).
 *
 * Networking: direct HTTPS to the single canonical server
 * (https://kchat-real.onrender.com). There is NO Tor / Orbot integration
 * any more — it was removed on 2026-12-08 (see SECURITY-REMEDIATION-
 * 2026-12-08.md). The free VPN is Cloudflare WARP, which lives in the
 * separate 1.1.1.1 app: this activity registers the KchatVpn Capacitor
 * plugin, which only reports whether a system VPN is active / whether
 * the WARP app is installed, and opens the WARP app or its Play Store
 * page. Kchat never turns a VPN on by itself and never bundles one.
 *
 * This activity also handles the invite deep link (kchat://invite and
 * the https /invite landing page) and hands it to the web client, which
 * parses it with the same parseInvite() the web and iOS clients use.
 */
public class MainActivity extends BridgeActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // K-16: FLAG_SECURE for the whole app — blocks screenshots, screen
        // recordings, and the chat content showing in the recents thumbnail.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        // Free-VPN plugin: VPN status + open-WARP handoff (see VpnPlugin).
        registerPlugin(VpnPlugin.class);
        // Re-inject after every page load (covers the first load and any reload).
        if (getBridge() != null) {
            getBridge().addWebViewListener(new WebViewListener() {
                @Override
                public void onPageLoaded(WebView webView) {
                    injectInviteLink();
                }
            });
        }
        handleInviteIntent(getIntent());
    }

    // Deep link (launchMode singleTask): a new invite link arriving while
    // the app is already open lands here instead of onCreate.
    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleInviteIntent(intent);
    }

    /**
     * Interop deep link: accept a kchat://invite?u=<username>&n=<name> link
     * (canonical invite format) or the https form
     * https://kchat-real.onrender.com/invite?u=<username>&n=<name> (the /invite
     * landing page on the canonical server). The link is stored and handed
     * to the WebView as window.KchatInviteLink + a 'kchatinvite' event; the
     * client parses it with the same parseInvite() the web and iOS clients
     * use, and opens the chat (or holds it until login). Nothing here
     * trusts the link beyond that: the client still looks the username up
     * on the server before opening any chat.
     */
    private String pendingInviteLink = null;

    private void handleInviteIntent(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        android.net.Uri data = intent.getData();
        String scheme = data.getScheme();
        if (scheme == null) return;
        boolean isKchatInvite = "kchat".equals(scheme) && "invite".equals(data.getHost());
        boolean isHttpsInvite = "https".equals(scheme)
                && "kchat-real.onrender.com".equals(data.getHost())
                && data.getPath() != null && data.getPath().startsWith("/invite");
        if (!isKchatInvite && !isHttpsInvite) return;
        pendingInviteLink = data.toString();
        injectInviteLink();
    }

    private void injectInviteLink() {
        if (pendingInviteLink == null) return;
        if (getBridge() == null || getBridge().getWebView() == null) return;
        try {
            String js = "window.KchatInviteLink=" + JSONObject.quote(pendingInviteLink)
                    + ";window.dispatchEvent(new Event('kchatinvite'));";
            getBridge().getWebView().evaluateJavascript(js, null);
        } catch (Exception ignored) {}
    }
}

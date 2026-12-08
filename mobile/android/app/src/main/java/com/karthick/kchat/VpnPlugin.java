package com.karthick.kchat;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * Free-VPN handoff for Kchat (Android only).
 *
 * Kchat does NOT bundle a VPN and cannot turn one on by itself: no free
 * VPN can be embedded in this app and auto-shift country without its own
 * app. The default free VPN is Cloudflare WARP, free with no account and
 * no data limit, in the separate 1.1.1.1 app
 * (com.cloudflare.onedotonedotonedotone). WARP automatically routes the
 * device through the nearest Cloudflare edge — the exit country stays
 * roughly the user's own country; WARP cannot pick a different country.
 *
 * This plugin only does two honest things:
 *  - getStatus(): is a system VPN active right now (any VPN, not just
 *    WARP), and is the WARP app installed.
 *  - openWarp(): open the WARP app if installed, otherwise its Play
 *    Store page. The user enables WARP there; Kchat never enables it.
 *
 * Without a VPN the user's IP is visible to the server and the network.
 * Messages stay end-to-end encrypted either way — the VPN only hides
 * the IP, it does not change the encryption.
 */
@CapacitorPlugin(name = "KchatVpn")
public class VpnPlugin extends Plugin {

    private static final String WARP_PACKAGE = "com.cloudflare.onedotonedotonedotone";
    private static final String WARP_STORE_URL =
            "https://play.google.com/store/apps/details?id=" + WARP_PACKAGE;

    @PluginMethod
    public void getStatus(PluginCall call) {
        JSObject ret = new JSObject();
        ret.put("vpnActive", isVpnActive());
        ret.put("warpInstalled", isWarpInstalled());
        call.resolve(ret);
    }

    @PluginMethod
    public void openWarp(PluginCall call) {
        try {
            Context ctx = getContext();
            if (isWarpInstalled()) {
                Intent launch = ctx.getPackageManager().getLaunchIntentForPackage(WARP_PACKAGE);
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(launch);
                    call.resolve(new JSObject().put("opened", "app"));
                    return;
                }
            }
            Intent store = new Intent(Intent.ACTION_VIEW,
                    Uri.parse("market://details?id=" + WARP_PACKAGE));
            store.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(store);
            call.resolve(new JSObject().put("opened", "store"));
        } catch (Exception e) {
            try {
                Intent web = new Intent(Intent.ACTION_VIEW, Uri.parse(WARP_STORE_URL));
                web.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                getContext().startActivity(web);
                call.resolve(new JSObject().put("opened", "store-web"));
            } catch (Exception e2) {
                call.reject("Could not open the WARP app or its store page: " + e2.getMessage());
            }
        }
    }

    private boolean isVpnActive() {
        try {
            ConnectivityManager cm = (ConnectivityManager)
                    getContext().getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                Network active = cm.getActiveNetwork();
                if (active == null) return false;
                NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isWarpInstalled() {
        try {
            getContext().getPackageManager().getPackageInfo(WARP_PACKAGE, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        } catch (Exception e) {
            return false;
        }
    }
}

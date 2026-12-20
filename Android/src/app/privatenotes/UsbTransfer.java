package app.privatenotes;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.mtp.MtpConstants;
import android.mtp.MtpDevice;
import android.mtp.MtpObjectInfo;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.File;

/**
 * Copies files to another phone connected by a USB cable.
 *
 * This phone acts as the USB host (like a computer would) and the other phone shares its storage over MTP,
 * the protocol phones use for "File transfer". The files land in the other phone's Download folder.
 * Runs on a background thread. Returns "ok" or a short reason the page turns into instructions.
 */
final class UsbTransfer {
    private static final int ROOT = 0xFFFFFFFF;
    private static final String PERMISSION_ACTION = "app.privatenotes.USB_PERMISSION";

    private UsbTransfer() { }

    static String send(MainActivity activity, File[] files, String[] names) {
        UsbManager um = (UsbManager) activity.getSystemService(Context.USB_SERVICE);
        if (um == null) return "no_usb_host";
        UsbDevice device = null;
        boolean anything = false;
        for (UsbDevice d : um.getDeviceList().values()) {
            anything = true;
            if (isMtp(d)) { device = d; break; }
        }
        if (device == null) return anything ? "not_file_transfer" : "no_device";

        if (!um.hasPermission(device)) {
            int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
            Intent intent = new Intent(PERMISSION_ACTION).setPackage(activity.getPackageName());
            PendingIntent pi = PendingIntent.getBroadcast(activity, 0, intent, flags);
            activity.allowSystemScreen();
            um.requestPermission(device, pi);
            long end = System.currentTimeMillis() + 60_000;
            while (!um.hasPermission(device) && System.currentTimeMillis() < end) {
                try { Thread.sleep(300); } catch (InterruptedException e) { return "denied"; }
            }
            if (!um.hasPermission(device)) return "denied";
        }

        UsbDeviceConnection conn = um.openDevice(device);
        if (conn == null) return "open_failed";
        MtpDevice mtp = new MtpDevice(device);
        try {
            if (!mtp.open(conn)) { conn.close(); return "open_failed"; }
            int[] storages = mtp.getStorageIds();
            if (storages == null || storages.length == 0) return "no_storage"; // other phone locked or access not allowed
            int storage = storages[0];
            int parent = findFolder(mtp, storage, "Download");
            for (int k = 0; k < files.length; k++) {
                File f = files[k];
                MtpObjectInfo info = new MtpObjectInfo.Builder()
                        .setStorageId(storage)
                        .setParent(parent)
                        .setName(names[k])
                        .setFormat(MtpConstants.FORMAT_UNDEFINED)
                        .setCompressedSize(f.length())
                        .build();
                MtpObjectInfo created = mtp.sendObjectInfo(info);
                if (created == null) return "send_failed";
                ParcelFileDescriptor pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
                boolean ok;
                try {
                    ok = mtp.sendObject(created.getObjectHandle(), f.length(), pfd);
                } finally {
                    try { pfd.close(); } catch (Exception ignored) { }
                }
                if (!ok) return "send_failed";
            }
            return "ok";
        } catch (Exception e) {
            return "send_failed";
        } finally {
            try { mtp.close(); } catch (Exception ignored) { }
        }
    }

    /** A phone sharing files shows up as an MTP interface (vendor class named "MTP") or as PTP (still-image class). */
    private static boolean isMtp(UsbDevice d) {
        for (int i = 0; i < d.getInterfaceCount(); i++) {
            UsbInterface itf = d.getInterface(i);
            if (itf.getInterfaceClass() == UsbConstants.USB_CLASS_STILL_IMAGE) return true;
            String name = itf.getName();
            if (itf.getInterfaceClass() == UsbConstants.USB_CLASS_VENDOR_SPEC && name != null && name.toUpperCase().contains("MTP")) return true;
        }
        return false;
    }

    private static int findFolder(MtpDevice mtp, int storage, String name) {
        int[] handles = mtp.getObjectHandles(storage, 0, ROOT);
        if (handles == null || handles.length == 0) handles = mtp.getObjectHandles(storage, 0, 0);
        if (handles == null) return ROOT;
        int checked = 0;
        for (int h : handles) {
            if (++checked > 600) break;
            MtpObjectInfo oi = mtp.getObjectInfo(h);
            if (oi != null && oi.getFormat() == MtpConstants.FORMAT_ASSOCIATION && name.equalsIgnoreCase(oi.getName())
                    && (oi.getParent() == 0 || oi.getParent() == ROOT)) return h;
        }
        return ROOT;
    }
}

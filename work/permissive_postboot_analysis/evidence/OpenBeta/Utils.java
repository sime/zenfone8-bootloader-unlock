package com.asus.openbeta2.utils;

import android.R;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.util.Log;
import com.asus.commonres.AsusResTheme;
import com.asus.commonres.AsusResUtils;
import com.asus.openbeta2.NetworkActivity;
import com.asus.openbeta2.ProtocolActivity;
import com.asus.openbeta2.WebActivity;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Locale;

/* loaded from: classes.dex */
public class Utils {
    public static final int ERROR_AUTHENTICATION = -4;
    public static final int ERROR_BAD_URL = -12;
    public static final int ERROR_CONNECT = -6;
    public static final int ERROR_FAILED_SSL_HANDSHAKE = -11;
    public static final int ERROR_FILE = -13;
    public static final int ERROR_FILE_NOT_FOUND = -14;
    public static final int ERROR_HOST_LOOKUP = -2;
    public static final int ERROR_IO = -7;
    public static final int ERROR_PROXY_AUTHENTICATION = -5;
    public static final int ERROR_REDIRECT_LOOP = -9;
    public static final int ERROR_TIMEOUT = -8;
    public static final int ERROR_TOO_MANY_REQUESTS = -15;
    public static final int ERROR_UNKNOWN = -1;
    public static final int ERROR_UNSAFE_RESOURCE = -16;
    public static final int ERROR_UNSUPPORTED_AUTH_SCHEME = -3;
    public static final int ERROR_UNSUPPORTED_SCHEME = -10;
    public static final int NETWORK_CELLULAR = 1;
    public static final int NETWORK_ETHERNET = 3;
    public static final int NETWORK_NONE = 0;
    public static final int NETWORK_WIFI = 2;
    public static final int NOT_DEFINED = Integer.MIN_VALUE;
    public static final String QUESTIONNAIRE_URL = "https://gamespace.asus.com/questionnaire/";
    private static final String TAG = "OpenBeta->Utils";
    private static Utils instance;
    private String IMEI;
    private String IMEI2;
    private ServiceUtils service;

    private Utils() {
    }

    public static synchronized Utils getInstance() {
        Utils utils;
        synchronized (Utils.class) {
            if (instance == null) {
                instance = new Utils();
            }
            utils = instance;
        }
        return utils;
    }

    public void syncData() {
        this.service = ServiceUtils.getInstance();
        getModemIMEI();
        getModemIMEI2();
    }

    public String getIMEI() {
        return this.IMEI;
    }

    public String getIMEI2() {
        return this.IMEI2;
    }

    public int getNetworkState(Context context) {
        NetworkCapabilities networkCapabilities;
        ConnectivityManager connectivityManager = (ConnectivityManager) context.getSystemService("connectivity");
        if (connectivityManager != null && (networkCapabilities = connectivityManager.getNetworkCapabilities(connectivityManager.getActiveNetwork())) != null) {
            if (networkCapabilities.hasTransport(0)) {
                return 1;
            }
            if (networkCapabilities.hasTransport(1)) {
                return 2;
            }
            if (networkCapabilities.hasTransport(3)) {
                return 3;
            }
        }
        return 0;
    }

    private void getModemIMEI() {
        this.IMEI = this.service.getIMEI();
    }

    private void getModemIMEI2() {
        this.IMEI2 = this.service.getIMEI2();
    }

    public void goToWeb(Context context) {
        Intent intent = new Intent();
        intent.setClass(context, WebActivity.class);
        context.startActivity(intent);
    }

    public void goToWeb(Context context, String setAction) {
        Intent intent = new Intent();
        intent.setClass(context, WebActivity.class);
        intent.setAction(setAction);
        context.startActivity(intent);
    }

    public void goToProtocol(Context context) {
        Intent intent = new Intent();
        intent.setClass(context, ProtocolActivity.class);
        context.startActivity(intent);
    }

    public void goToNetwork(Boolean isForMainFrame, Boolean isServerMaintain, String AuthToken, String getUrl, Context context) {
        Intent intent = new Intent();
        intent.putExtra("isForMainFrame", isForMainFrame);
        intent.putExtra("isServerMaintain", isServerMaintain);
        if (getNetworkState(context) == 0) {
            intent.setAction("NETWORK_NONE");
        }
        if (isForMainFrame.booleanValue()) {
            intent.putExtra("getUrl", getUrl);
        }
        intent.putExtra("AuthToken", AuthToken);
        intent.setClass(context, NetworkActivity.class);
        context.startActivity(intent);
    }

    public String getModel() {
        return Build.DEVICE;
    }

    public String getLang(Context context) {
        return context.getResources().getConfiguration().getLocales().get(0).getLanguage();
    }

    public String getCountry(Context context) {
        Locale locale = context.getResources().getConfiguration().getLocales().get(0);
        locale.getCountry();
        locale.getDisplayCountry();
        Log.d(TAG, "getDisplayCountry : " + locale.getDisplayCountry());
        Log.d(TAG, "getCountry : " + locale.getCountry());
        return locale.getCountry();
    }

    public String getSN() {
        return this.service.getSSN();
    }

    public String getSystemVersion() {
        return Build.VERSION.RELEASE;
    }

    public String getBuildVersion() {
        return Build.PRODUCT + "-" + Build.VERSION.INCREMENTAL + "-" + Build.TYPE;
    }

    public String getCarrier() {
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            return (String) cls.getMethod("get", String.class).invoke(cls, "ro.vendor.product.carrier");
        } catch (ClassNotFoundException | IllegalAccessException | NoSuchMethodException | InvocationTargetException unused) {
            return "null";
        }
    }

    public static int setThemeColorCode(Context context) {
        int attributeColorRes = AsusResTheme.getAttributeColorRes(context, AsusResUtils.getAsusResThemeStyle(context), R.attr.colorAccent);
        Log.d(TAG, "retColor : " + attributeColorRes + " attr.colorAccent : " + R.attr.colorAccent);
        return attributeColorRes;
    }

    public boolean isROGPhone(Context context) {
        boolean hasSystemFeature = context.getPackageManager().hasSystemFeature("asus.software.zenui.rog");
        Log.d(TAG, "isROGphone : " + hasSystemFeature);
        return hasSystemFeature;
    }

    /* JADX WARN: Code restructure failed: missing block: B:23:0x003d, code lost:
    
        if ("Unknown".equals(r3) != false) goto L11;
     */
    /* JADX WARN: Removed duplicated region for block: B:14:0x008a  */
    /* JADX WARN: Removed duplicated region for block: B:16:0x0092 A[RETURN] */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    public String isUrlLogo(Context context) {
        String str;
        String str2 = "Unknown";
        if (isROGPhone(context)) {
            Log.d(TAG, "is ROG Phone!");
            return "rog";
        }
        Log.d(TAG, "is not ROG Phone");
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            Method method = cls.getMethod("get", String.class);
            str = (String) method.invoke(cls, "ro.config.versatility");
            if (str != null) {
                try {
                } catch (ClassNotFoundException | IllegalAccessException | NoSuchMethodException | InvocationTargetException e) {
                    e = e;
                    str2 = str;
                    Log.d(TAG, "isUrlLogo : " + e.toString());
                    str = str2;
                    Log.d(TAG, "country is : " + str);
                    if ("IN".equals(str)) {
                    }
                }
            }
            str = (String) method.invoke(cls, "ro.vendor.config.versatility");
        } catch (ClassNotFoundException | IllegalAccessException | NoSuchMethodException | InvocationTargetException e2) {
            e = e2;
        }
        Log.d(TAG, "country is : " + str);
        if ("IN".equals(str)) {
            return "zenfone";
        }
        Log.d(TAG, "use asus logo");
        return "asus";
    }
}

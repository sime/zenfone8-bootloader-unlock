package com.asus.openbeta2.utils;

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
    public static final java.lang.String QUESTIONNAIRE_URL = "https://gamespace.asus.com/questionnaire/";
    private static final java.lang.String TAG = "OpenBeta->Utils";
    private static com.asus.openbeta2.utils.Utils instance;
    private java.lang.String IMEI;
    private java.lang.String IMEI2;
    private com.asus.openbeta2.utils.ServiceUtils service;

    private Utils() {
            r0 = this;
            r0.<init>()
            return
    }

    public static synchronized com.asus.openbeta2.utils.Utils getInstance() {
            java.lang.Class<com.asus.openbeta2.utils.Utils> r0 = com.asus.openbeta2.utils.Utils.class
            monitor-enter(r0)
            com.asus.openbeta2.utils.Utils r1 = com.asus.openbeta2.utils.Utils.instance     // Catch: java.lang.Throwable -> L12
            if (r1 != 0) goto Le
            com.asus.openbeta2.utils.Utils r1 = new com.asus.openbeta2.utils.Utils     // Catch: java.lang.Throwable -> L12
            r1.<init>()     // Catch: java.lang.Throwable -> L12
            com.asus.openbeta2.utils.Utils.instance = r1     // Catch: java.lang.Throwable -> L12
        Le:
            com.asus.openbeta2.utils.Utils r1 = com.asus.openbeta2.utils.Utils.instance     // Catch: java.lang.Throwable -> L12
            monitor-exit(r0)
            return r1
        L12:
            r1 = move-exception
            monitor-exit(r0)
            throw r1
    }

    private void getModemIMEI() {
            r1 = this;
            com.asus.openbeta2.utils.ServiceUtils r0 = r1.service
            java.lang.String r0 = r0.getIMEI()
            r1.IMEI = r0
            return
    }

    private void getModemIMEI2() {
            r1 = this;
            com.asus.openbeta2.utils.ServiceUtils r0 = r1.service
            java.lang.String r0 = r0.getIMEI2()
            r1.IMEI2 = r0
            return
    }

    public static int setThemeColorCode(android.content.Context r3) {
            int r0 = com.asus.commonres.AsusResUtils.getAsusResThemeStyle(r3)
            r1 = 16843829(0x1010435, float:2.3696576E-38)
            int r3 = com.asus.commonres.AsusResTheme.getAttributeColorRes(r3, r0, r1)
            java.lang.StringBuilder r0 = new java.lang.StringBuilder
            r0.<init>()
            java.lang.String r2 = "retColor : "
            java.lang.StringBuilder r0 = r0.append(r2)
            java.lang.StringBuilder r0 = r0.append(r3)
            java.lang.String r2 = " attr.colorAccent : "
            java.lang.StringBuilder r0 = r0.append(r2)
            java.lang.StringBuilder r0 = r0.append(r1)
            java.lang.String r0 = r0.toString()
            java.lang.String r1 = "OpenBeta->Utils"
            android.util.Log.d(r1, r0)
            return r3
    }

    public java.lang.String getBuildVersion() {
            r2 = this;
            java.lang.StringBuilder r2 = new java.lang.StringBuilder
            r2.<init>()
            java.lang.String r0 = android.os.Build.PRODUCT
            java.lang.StringBuilder r2 = r2.append(r0)
            java.lang.String r0 = "-"
            java.lang.StringBuilder r2 = r2.append(r0)
            java.lang.String r1 = android.os.Build.VERSION.INCREMENTAL
            java.lang.StringBuilder r2 = r2.append(r1)
            java.lang.StringBuilder r2 = r2.append(r0)
            java.lang.String r0 = android.os.Build.TYPE
            java.lang.StringBuilder r2 = r2.append(r0)
            java.lang.String r2 = r2.toString()
            return r2
    }

    public java.lang.String getCarrier() {
            r5 = this;
            java.lang.String r5 = "android.os.SystemProperties"
            java.lang.Class r5 = java.lang.Class.forName(r5)     // Catch: java.lang.Throwable -> L21
            java.lang.String r0 = "get"
            r1 = 1
            java.lang.Class[] r2 = new java.lang.Class[r1]     // Catch: java.lang.Throwable -> L21
            java.lang.Class<java.lang.String> r3 = java.lang.String.class
            r4 = 0
            r2[r4] = r3     // Catch: java.lang.Throwable -> L21
            java.lang.reflect.Method r0 = r5.getMethod(r0, r2)     // Catch: java.lang.Throwable -> L21
            java.lang.Object[] r1 = new java.lang.Object[r1]     // Catch: java.lang.Throwable -> L21
            java.lang.String r2 = "ro.vendor.product.carrier"
            r1[r4] = r2     // Catch: java.lang.Throwable -> L21
            java.lang.Object r5 = r0.invoke(r5, r1)     // Catch: java.lang.Throwable -> L21
            java.lang.String r5 = (java.lang.String) r5     // Catch: java.lang.Throwable -> L21
            return r5
        L21:
            java.lang.String r5 = "null"
            return r5
    }

    public java.lang.String getCountry(android.content.Context r3) {
            r2 = this;
            android.content.res.Resources r2 = r3.getResources()
            android.content.res.Configuration r2 = r2.getConfiguration()
            android.os.LocaleList r2 = r2.getLocales()
            r3 = 0
            java.util.Locale r2 = r2.get(r3)
            r2.getCountry()
            r2.getDisplayCountry()
            java.lang.StringBuilder r3 = new java.lang.StringBuilder
            r3.<init>()
            java.lang.String r0 = "getDisplayCountry : "
            java.lang.StringBuilder r3 = r3.append(r0)
            java.lang.String r0 = r2.getDisplayCountry()
            java.lang.StringBuilder r3 = r3.append(r0)
            java.lang.String r3 = r3.toString()
            java.lang.String r0 = "OpenBeta->Utils"
            android.util.Log.d(r0, r3)
            java.lang.StringBuilder r3 = new java.lang.StringBuilder
            r3.<init>()
            java.lang.String r1 = "getCountry : "
            java.lang.StringBuilder r3 = r3.append(r1)
            java.lang.String r1 = r2.getCountry()
            java.lang.StringBuilder r3 = r3.append(r1)
            java.lang.String r3 = r3.toString()
            android.util.Log.d(r0, r3)
            java.lang.String r2 = r2.getCountry()
            return r2
    }

    public java.lang.String getIMEI() {
            r0 = this;
            java.lang.String r0 = r0.IMEI
            return r0
    }

    public java.lang.String getIMEI2() {
            r0 = this;
            java.lang.String r0 = r0.IMEI2
            return r0
    }

    public java.lang.String getLang(android.content.Context r1) {
            r0 = this;
            android.content.res.Resources r0 = r1.getResources()
            android.content.res.Configuration r0 = r0.getConfiguration()
            android.os.LocaleList r0 = r0.getLocales()
            r1 = 0
            java.util.Locale r0 = r0.get(r1)
            java.lang.String r0 = r0.getLanguage()
            return r0
    }

    public java.lang.String getModel() {
            r0 = this;
            java.lang.String r0 = android.os.Build.DEVICE
            return r0
    }

    public int getNetworkState(android.content.Context r3) {
            r2 = this;
            java.lang.String r2 = "connectivity"
            java.lang.Object r2 = r3.getSystemService(r2)
            android.net.ConnectivityManager r2 = (android.net.ConnectivityManager) r2
            r3 = 0
            if (r2 != 0) goto Lc
            return r3
        Lc:
            android.net.Network r0 = r2.getActiveNetwork()
            android.net.NetworkCapabilities r2 = r2.getNetworkCapabilities(r0)
            if (r2 == 0) goto L2e
            boolean r0 = r2.hasTransport(r3)
            r1 = 1
            if (r0 == 0) goto L1e
            return r1
        L1e:
            boolean r0 = r2.hasTransport(r1)
            if (r0 == 0) goto L26
            r2 = 2
            return r2
        L26:
            r0 = 3
            boolean r2 = r2.hasTransport(r0)
            if (r2 == 0) goto L2e
            return r0
        L2e:
            return r3
    }

    public java.lang.String getSN() {
            r0 = this;
            com.asus.openbeta2.utils.ServiceUtils r0 = r0.service
            java.lang.String r0 = r0.getSSN()
            return r0
    }

    public java.lang.String getSystemVersion() {
            r0 = this;
            java.lang.String r0 = android.os.Build.VERSION.RELEASE
            return r0
    }

    public void goToNetwork(java.lang.Boolean r3, java.lang.Boolean r4, java.lang.String r5, java.lang.String r6, android.content.Context r7) {
            r2 = this;
            android.content.Intent r0 = new android.content.Intent
            r0.<init>()
            java.lang.String r1 = "isForMainFrame"
            r0.putExtra(r1, r3)
            java.lang.String r1 = "isServerMaintain"
            r0.putExtra(r1, r4)
            int r2 = r2.getNetworkState(r7)
            if (r2 != 0) goto L1a
            java.lang.String r2 = "NETWORK_NONE"
            r0.setAction(r2)
        L1a:
            boolean r2 = r3.booleanValue()
            if (r2 == 0) goto L25
            java.lang.String r2 = "getUrl"
            r0.putExtra(r2, r6)
        L25:
            java.lang.String r2 = "AuthToken"
            r0.putExtra(r2, r5)
            java.lang.Class<com.asus.openbeta2.NetworkActivity> r2 = com.asus.openbeta2.NetworkActivity.class
            r0.setClass(r7, r2)
            r7.startActivity(r0)
            return
    }

    public void goToProtocol(android.content.Context r2) {
            r1 = this;
            android.content.Intent r1 = new android.content.Intent
            r1.<init>()
            java.lang.Class<com.asus.openbeta2.ProtocolActivity> r0 = com.asus.openbeta2.ProtocolActivity.class
            r1.setClass(r2, r0)
            r2.startActivity(r1)
            return
    }

    public void goToWeb(android.content.Context r2) {
            r1 = this;
            android.content.Intent r1 = new android.content.Intent
            r1.<init>()
            java.lang.Class<com.asus.openbeta2.WebActivity> r0 = com.asus.openbeta2.WebActivity.class
            r1.setClass(r2, r0)
            r2.startActivity(r1)
            return
    }

    public void goToWeb(android.content.Context r2, java.lang.String r3) {
            r1 = this;
            android.content.Intent r1 = new android.content.Intent
            r1.<init>()
            java.lang.Class<com.asus.openbeta2.WebActivity> r0 = com.asus.openbeta2.WebActivity.class
            r1.setClass(r2, r0)
            r1.setAction(r3)
            r2.startActivity(r1)
            return
    }

    public boolean isROGPhone(android.content.Context r2) {
            r1 = this;
            android.content.pm.PackageManager r1 = r2.getPackageManager()
            java.lang.String r2 = "asus.software.zenui.rog"
            boolean r1 = r1.hasSystemFeature(r2)
            java.lang.StringBuilder r2 = new java.lang.StringBuilder
            r2.<init>()
            java.lang.String r0 = "isROGphone : "
            java.lang.StringBuilder r2 = r2.append(r0)
            java.lang.StringBuilder r2 = r2.append(r1)
            java.lang.String r2 = r2.toString()
            java.lang.String r0 = "OpenBeta->Utils"
            android.util.Log.d(r0, r2)
            return r1
    }

    public java.lang.String isUrlLogo(android.content.Context r7) {
            r6 = this;
            java.lang.String r0 = "Unknown"
            boolean r6 = r6.isROGPhone(r7)
            java.lang.String r7 = "OpenBeta->Utils"
            if (r6 == 0) goto L12
            java.lang.String r6 = "is ROG Phone!"
            android.util.Log.d(r7, r6)
            java.lang.String r6 = "rog"
            return r6
        L12:
            java.lang.String r6 = "is not ROG Phone"
            android.util.Log.d(r7, r6)
            java.lang.String r6 = "android.os.SystemProperties"
            java.lang.Class r6 = java.lang.Class.forName(r6)     // Catch: java.lang.Throwable -> L50
            java.lang.String r1 = "get"
            r2 = 1
            java.lang.Class[] r3 = new java.lang.Class[r2]     // Catch: java.lang.Throwable -> L50
            java.lang.Class<java.lang.String> r4 = java.lang.String.class
            r5 = 0
            r3[r5] = r4     // Catch: java.lang.Throwable -> L50
            java.lang.reflect.Method r1 = r6.getMethod(r1, r3)     // Catch: java.lang.Throwable -> L50
            java.lang.Object[] r3 = new java.lang.Object[r2]     // Catch: java.lang.Throwable -> L50
            java.lang.String r4 = "ro.config.versatility"
            r3[r5] = r4     // Catch: java.lang.Throwable -> L50
            java.lang.Object r3 = r1.invoke(r6, r3)     // Catch: java.lang.Throwable -> L50
            java.lang.String r3 = (java.lang.String) r3     // Catch: java.lang.Throwable -> L50
            if (r3 == 0) goto L3f
            boolean r0 = r0.equals(r3)     // Catch: java.lang.Throwable -> L4d
            if (r0 == 0) goto L6c
        L3f:
            java.lang.Object[] r0 = new java.lang.Object[r2]     // Catch: java.lang.Throwable -> L4d
            java.lang.String r2 = "ro.vendor.config.versatility"
            r0[r5] = r2     // Catch: java.lang.Throwable -> L4d
            java.lang.Object r6 = r1.invoke(r6, r0)     // Catch: java.lang.Throwable -> L4d
            java.lang.String r6 = (java.lang.String) r6     // Catch: java.lang.Throwable -> L4d
            r3 = r6
            goto L6c
        L4d:
            r6 = move-exception
            r0 = r3
            goto L51
        L50:
            r6 = move-exception
        L51:
            java.lang.StringBuilder r1 = new java.lang.StringBuilder
            r1.<init>()
            java.lang.String r2 = "isUrlLogo : "
            java.lang.StringBuilder r1 = r1.append(r2)
            java.lang.String r6 = r6.toString()
            java.lang.StringBuilder r6 = r1.append(r6)
            java.lang.String r6 = r6.toString()
            android.util.Log.d(r7, r6)
            r3 = r0
        L6c:
            java.lang.StringBuilder r6 = new java.lang.StringBuilder
            r6.<init>()
            java.lang.String r0 = "country is : "
            java.lang.StringBuilder r6 = r6.append(r0)
            java.lang.StringBuilder r6 = r6.append(r3)
            java.lang.String r6 = r6.toString()
            android.util.Log.d(r7, r6)
            java.lang.String r6 = "IN"
            boolean r6 = r6.equals(r3)
            if (r6 == 0) goto L92
            java.lang.String r6 = "use asus logo"
            android.util.Log.d(r7, r6)
            java.lang.String r6 = "asus"
            return r6
        L92:
            java.lang.String r6 = "zenfone"
            return r6
    }

    public void syncData() {
            r1 = this;
            com.asus.openbeta2.utils.ServiceUtils r0 = com.asus.openbeta2.utils.ServiceUtils.getInstance()
            r1.service = r0
            r1.getModemIMEI()
            r1.getModemIMEI2()
            return
    }
}

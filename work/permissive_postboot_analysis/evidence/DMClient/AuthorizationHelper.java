package e2;

import android.app.ActivityManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.media.AudioManager;
import android.media.AudioRecordingConfiguration;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IUserManager;
import android.os.PowerManager;
import android.os.Process;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.os.UserHandle;
import android.provider.Settings;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.text.Html;
import android.text.TextUtils;
import com.asus.dm.R;
import com.asus.dm.httpconnect.HttpApiCode;
import com.asus.dm.httpconnect.Net.http.mode.ApiCode;
import com.asus.dm.httpconnect.receiveBean.CheckAppUpdateBean;
import com.asus.dm.httpconnect.receiveBean.CheckFotaBean;
import com.asus.dm.httpconnect.receiveBean.LocalReleaseNote;
import com.asus.dm.httpconnect.receiveBean.ReleaseNote;
import com.asus.dm.httpconnect.receiveBean.UpdateConfig;
import com.asus.dm.jobs.NetworkJobService;
import com.asus.dm.systemupdate.PayloadInfo;
import com.google.gson.Gson;
import io.reactivex.annotations.SchedulerSupport;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.text.DateFormat;
import java.text.DecimalFormat;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import org.json.JSONException;
import org.json.JSONObject;

/* compiled from: Utils.java */
/* loaded from: classes.dex */
public class h {
    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int A(Context context, int i7) {
        return h1.a.a(context, g(context), i7);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static UserHandle B(Context context) {
        return UserHandle.getUserHandleForUid(context.getApplicationInfo().uid);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int C(Context context) {
        return context.getApplicationInfo().uid / 100000;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean D(Context context) {
        return f.y(context) != -1;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean E(Context context) {
        c.c("utils", "hasForegroundServiceExceptSelf");
        for (ActivityManager.RunningServiceInfo runningServiceInfo : ((ActivityManager) context.getSystemService("activity")).getRunningServices(Integer.MAX_VALUE)) {
            if (runningServiceInfo.foreground && Process.myPid() != runningServiceInfo.pid) {
                c.c("utils", "hasForegroundService, service: " + runningServiceInfo.service + ", pid: " + runningServiceInfo.pid);
                return true;
            }
        }
        return false;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean F(Context context) {
        return f.A(context) != -1;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean G(Context context) {
        return f.C(context) != -1;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean H(Context context) {
        return f.D(context) != -1;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean I(Context context) {
        return f.I(context) != -1;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean J(Context context) {
        return "AI2205".equalsIgnoreCase(e.c("ro.build.product", ""));
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean K() {
        int a7 = e.a("ro.vendor.sys.cta.security", 0);
        if (a7 == 0) {
            a7 = e.a("persist.sys.cta.security", 0);
        }
        if (a7 == 0) {
            a7 = e.a("persist.vendor.sys.cta.security", 0);
        }
        if (a7 == 1) {
            c.a("utils", "CTA/CN image.");
            return true;
        }
        String c7 = e.c("ro.build.asus.sku", "Unknow");
        if (c7 == null || "Unknow".equals(c7)) {
            c7 = e.c("ro.vendor.build.asus.sku", "Unknow");
        }
        if (c7 == null || !c7.toLowerCase().startsWith("cn")) {
            c.a("utils", "image sku " + c7);
            return false;
        }
        c.a("utils", "image = " + c7 + ", CN image.");
        return true;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean L() {
        String c7 = e.c("persist.sys.systemmode", "");
        return "11".equals(c7) || "6".equals(c7);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean M(Context context) {
        try {
            c.c("utils", "isFlashlightOn, mode: " + Settings.Secure.getInt(context.getContentResolver(), "flashlight_enabled"));
            return Settings.Secure.getInt(context.getContentResolver(), "flashlight_enabled") == 1;
        } catch (Settings.SettingNotFoundException e7) {
            e7.printStackTrace();
            return false;
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean N(Context context, String str) {
        List<ActivityManager.RunningTaskInfo> runningTasks;
        if (context != null && !TextUtils.isEmpty(str) && (runningTasks = ((ActivityManager) context.getSystemService("activity")).getRunningTasks(1)) != null && runningTasks.size() > 0) {
            ComponentName componentName = runningTasks.get(0).topActivity;
            c.a("utils", "isForegroundActivity, activity: " + componentName.getClassName());
            if (str.equals(componentName.getClassName())) {
                return true;
            }
        }
        return false;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean O(Context context, String str) {
        List<ActivityManager.RunningTaskInfo> runningTasks;
        return (context == null || TextUtils.isEmpty(str) || (runningTasks = ((ActivityManager) context.getSystemService("activity")).getRunningTasks(1)) == null || runningTasks.size() <= 0 || !str.equals(runningTasks.get(0).topActivity.getPackageName())) ? false : true;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean P(Context context) {
        AudioManager audioManager = (AudioManager) context.getSystemService("audio");
        c.c("utils", "isMusicActive: " + audioManager.isMusicActive());
        return audioManager.isMusicActive();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean Q() {
        return e.a("ro.product.first_api_level", -1) >= 30;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean R(Context context) {
        AudioManager audioManager = (AudioManager) context.getSystemService("audio");
        c.c("utils", "isPhoneInCall, mode: " + audioManager.getMode());
        return audioManager.getMode() > 0;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean S(Context context) {
        boolean hasSystemFeature = context.getPackageManager().hasSystemFeature("asus.software.zenui.rog");
        c.a("utils", "isROGphone : " + hasSystemFeature);
        return hasSystemFeature;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int T(Context context) {
        if (M(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4771_FLASH_NIGHT_ON.getErrCode();
        }
        if (R(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4772_PHONE_IN_CALL.getErrCode();
        }
        if (P(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4773_MUSIC_ACTIVE.getErrCode();
        }
        if (X(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4774_TIMER_ON.getErrCode();
        }
        if (U(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4775_SOUND_RECODER_IN_USE.getErrCode();
        }
        if (E(context)) {
            return HttpApiCode.fotaStatusCode.STATUS_4776_FOREGROUND_SERVICE.getErrCode();
        }
        return 0;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean U(Context context) {
        c.c("utils", "isRecordInUse");
        for (AudioRecordingConfiguration audioRecordingConfiguration : ((AudioManager) context.getSystemService("audio")).getActiveRecordingConfigurations()) {
            if (!audioRecordingConfiguration.isClientSilenced()) {
                c.c("utils", "isRecordInUse, config " + audioRecordingConfiguration.toString());
                return true;
            }
        }
        return false;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean V(Context context) {
        return !((PowerManager) context.getSystemService("power")).isInteractive();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean W(Context context) {
        return com.asus.dm.utils.sim.b.b(context).a();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean X(Context context) {
        try {
            Bundle call = context.getContentResolver().call(Uri.parse("content://com.asus.deskclock.timerstopwatchstatusprovider"), "", (String) null, (Bundle) null);
            c.c("utils", "isTimerORStopWatchOn: ", Boolean.valueOf(call.getBoolean("status")));
            return call.getBoolean("status");
        } catch (Exception e7) {
            e7.printStackTrace();
            return false;
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean Y(Context context) {
        return Settings.Global.getInt(context.getContentResolver(), "device_provisioned", 0) != 0;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean Z(Context context, int i7) {
        String nameForUid;
        try {
            nameForUid = context.getPackageManager().getNameForUid(i7);
        } catch (Exception e7) {
            c.b("utils", "Fail to validate caller " + i7 + ". " + e7.getMessage());
        }
        if (!"com.asus.unlock".equals(nameForUid) && !"com.asus.openbeta2".equals(nameForUid) && !"com.asus.unlocktool".equals(nameForUid) && !"com.asus.cn.unlock".equals(nameForUid)) {
            c.d("utils", "An invalid caller : " + nameForUid);
            return false;
        }
        return d(context, nameForUid);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static CheckAppUpdateBean a(String str) {
        if (!TextUtils.isEmpty(str)) {
            try {
                JSONObject jSONObject = new JSONObject(str);
                return new CheckAppUpdateBean(jSONObject.getString("apkUrl"), jSONObject.getString("checkSum"), jSONObject.getString("packageName"), jSONObject.getString("appVer"), jSONObject.getString("downloadNetType"));
            } catch (JSONException unused) {
            }
        }
        return new CheckAppUpdateBean();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean a0(Context context) {
        return "zs675kw".equalsIgnoreCase(e.c("ro.build.product", ""));
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static PayloadInfo b(String str) {
        if (str != null && !str.equals("")) {
            try {
                JSONObject jSONObject = new JSONObject(str);
                return new PayloadInfo(jSONObject.getString("priority"), jSONObject.getString("version"), jSONObject.getString("url"), jSONObject.getLong("offset"), jSONObject.getLong("totalSize"), jSONObject.getLong("size"), jSONObject.getString("file_hash"), jSONObject.getString("file_size"), jSONObject.getString("meta_hash"), jSONObject.getString("meta_size"), jSONObject.getString("meta_powerwash"), jSONObject.getString("upload_server"), jSONObject.getString("android_version"));
            } catch (JSONException unused) {
            }
        }
        return new PayloadInfo();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean b0() {
        String c7 = e.c("ro.build.product", "");
        return "ZS590KS".equalsIgnoreCase(c7) || "ZS672KS".equalsIgnoreCase(c7);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    private static String c(String str) {
        if (str.contains("user") || str.contains("userdebug") || str.contains("eng")) {
            return str;
        }
        String[] split = str.split("-");
        StringBuilder sb = new StringBuilder();
        int i7 = 0;
        while (i7 < split.length - 1) {
            sb.append(split[i7]);
            sb.append("-");
            i7++;
        }
        sb.append(Build.TYPE);
        sb.append("-");
        sb.append(split[i7]);
        return sb.toString();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static LocalReleaseNote c0(String str, Context context) {
        try {
            FileInputStream openFileInput = context.openFileInput(str);
            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            byte[] bArr = new byte[openFileInput.available()];
            while (openFileInput.read(bArr) != -1) {
                byteArrayOutputStream.write(bArr);
            }
            byte[] byteArray = byteArrayOutputStream.toByteArray();
            byteArrayOutputStream.close();
            openFileInput.close();
            return (LocalReleaseNote) new Gson().fromJson(new String(byteArray), LocalReleaseNote.class);
        } catch (FileNotFoundException e7) {
            c.c("utils", "get releaseNote response FileNotFoundException " + e7.toString());
            return null;
        } catch (Exception e8) {
            c.c("utils", "get releaseNote response Exception " + e8.toString());
            e8.printStackTrace();
            return null;
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    private static boolean d(Context context, String str) {
        PackageManager packageManager = context.getPackageManager();
        try {
            try {
                if (packageManager.checkSignatures(packageManager.getPackageInfo(str, 64).applicationInfo.uid, packageManager.getPackageInfo("com.asus.filemanager", 64).applicationInfo.uid) == 0) {
                    return true;
                }
            } catch (PackageManager.NameNotFoundException unused) {
                c.b("utils", "checkSignaturesMatch() NotFoundException: com.asus.filemanager");
            }
            c.d("utils", str + " is not ASUS package.");
            return false;
        } catch (PackageManager.NameNotFoundException unused2) {
            c.b("utils", "checkSignaturesMatch() NotFoundException: " + str);
            return false;
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void d0(Context context, String str) {
        f.g1(context, true);
        Bundle bundle = new Bundle();
        bundle.putString("value", str);
        NetworkJobService.c(context, ApiCode.Request.HTTP_ERROR, bundle);
        j1.a.a(context).b("settings", "auto_download", str);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void e(Context context) {
        try {
            FileOutputStream openFileOutput = context.openFileOutput("fota_last_dd_des_content.json", 0);
            FileInputStream openFileInput = context.openFileInput("fota_dd_des_content.json");
            byte[] bArr = new byte[openFileInput.available()];
            openFileInput.read(bArr);
            openFileOutput.write(bArr);
            openFileInput.close();
            openFileOutput.close();
        } catch (FileNotFoundException e7) {
            c.b("utils", "file not found " + e7.toString());
        } catch (IOException e8) {
            c.b("utils", "file read error " + e8.toString());
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void e0(Context context, String str) {
        f.i1(context, true);
        Bundle bundle = new Bundle();
        bundle.putString("value", str);
        NetworkJobService.c(context, 1004, bundle);
        j1.a.a(context).b("settings", "update_overnight", str);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void f(Context context, String str) {
        String absolutePath = context.getFilesDir().getAbsolutePath();
        StringBuilder sb = new StringBuilder();
        if (!absolutePath.endsWith("/")) {
            absolutePath = absolutePath + "/";
        }
        sb.append(absolutePath);
        sb.append(str);
        File file = new File(sb.toString());
        if (file.exists()) {
            file.delete();
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void f0(Context context) {
        c.c("utils", "local update settings overnight: " + f.U(context) + " network type: " + f.h(context));
        if (!f.U(context)) {
            f.f1(context, true);
            e0(context, "true");
        }
        if (f.h(context) == 2) {
            f.t0(context, 0);
            d0(context, Integer.toString(0));
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int g(Context context) {
        return h1.b.a(context);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void g0(Context context, int i7) {
        c.c("utils", "set vendor.asus.fota.ongoing: " + i7);
        e.d("vendor.asus.fota.ongoing", Integer.toString(i7));
        Settings.Secure.putInt(context.getContentResolver(), "asus_factoryreset_enable", i7);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String h() {
        return K() ? "https://mdm.asus.com.cn/" : "https://dm.asus.com/";
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static void h0(Context context, boolean z6) {
        c.a("utils", "setRedDotonSetting : " + z6);
        Intent intent = new Intent();
        if (z6) {
            if (f.Q(context)) {
                c.c("utils", "reddot is on showing ");
                return;
            } else {
                f.b1(context, true);
                c.c("utils", "show reddot onsetting ");
                intent.setAction("action.settings.NOTIFY_SYSTEM_UPDATE_START");
            }
        } else {
            if (f.b0(context) || f.t(context)) {
                c.c("utils", "no need to dissmiss red dot " + f.b0(context) + " " + f.t(context));
                return;
            }
            f.b1(context, false);
            c.c("utils", "dismiss reddot onsetting ");
            intent.setAction("action.settings.NOTIFY_SYSTEM_UPDATE_END");
        }
        intent.setPackage("com.android.settings");
        context.sendBroadcastAsUser(intent, B(context));
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String i(String str) {
        String c7 = e.c("ro.vendor.build.fota.version", "");
        if ("".equals(c7)) {
            c7 = e.c("ro.build.fota.version", "");
        }
        if (!"".equals(c7)) {
            return c7;
        }
        if (str == null) {
            str = "";
        }
        return e.c("ro.build.version.incremental", str);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String i0(String str) {
        return Html.fromHtml(str, 63).toString();
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String j() {
        String c7 = e.c("ro.config.versatility", "Unknown");
        return (c7 == null || "Unknown".equals(c7)) ? e.c("ro.vendor.config.versatility", "Unknown") : c7;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static boolean j0() {
        return false;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int k(int i7) {
        IUserManager asInterface = IUserManager.Stub.asInterface(ServiceManager.getService("user"));
        if (asInterface == null) {
            return i7;
        }
        try {
            return asInterface.getCredentialOwnerProfile(i7);
        } catch (RemoteException unused) {
            c.a("utils", "getCredentialOwnerProfile error");
            return i7;
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    private static boolean k0(String str) {
        int indexOf;
        int lastIndexOf;
        if (str == null || (indexOf = str.indexOf("-")) >= (lastIndexOf = str.lastIndexOf("-"))) {
            return true;
        }
        String substring = str.substring(indexOf + 1, lastIndexOf);
        System.out.println(substring);
        return substring.contains("-");
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String l() {
        String c7 = e.c("ro.build.asus.version", "");
        if (c7 == null || "".equals(c7)) {
            c7 = e.c("ro.vendor.build.asus.version", "");
        }
        return "".equals(c7) ? e.c("ro.build.software.version", "") : c7;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String m(Context context, long j7) {
        Date date = new Date(j7);
        return z(context).format(date) + " " + new SimpleDateFormat("24".equals(Settings.System.getString(context.getContentResolver(), "time_12_24")) ? "HH:mm" : "h:mm a").format(date);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int n() {
        return K() ? R.string.download_and_upgrade : R.string.download_now;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static int o() {
        return e.a("ro.product.first_api_level", -1);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String p() {
        String c7 = e.c("persist.vendor.asus.foregroundapp", "Unknown");
        return (c7 == null || "Unknown".equals(c7)) ? e.c("sys.foregroundapp", "Unknown") : c7;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String q(Context context) {
        TelephonyManager telephonyManager = (TelephonyManager) context.getSystemService("phone");
        String networkOperator = telephonyManager.getNetworkOperator();
        String networkCountryIso = telephonyManager.getNetworkCountryIso();
        if (networkCountryIso != null && !"".equalsIgnoreCase(networkCountryIso)) {
            c.c("utils", "is android over Q " + networkCountryIso);
            return networkCountryIso;
        }
        if (networkOperator != null && !"".equalsIgnoreCase(networkOperator)) {
            c.c("utils", "operator: " + networkOperator);
            return networkOperator;
        }
        int i7 = K() ? 1 : 2;
        c.c("utils", "image is in cn ? " + i7);
        return i7 == 1 ? "cn" : "ww";
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String r(Context context) {
        PackageManager packageManager = context.getPackageManager();
        Intent intent = new Intent("android.intent.action.MAIN");
        intent.addCategory("android.intent.category.HOME");
        String str = packageManager.resolveActivity(intent, 65536).activityInfo.packageName;
        c.a("utils", "Launcher Package Name: " + str);
        return str != null ? str : "com.asus.launcher";
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String[] s(Context context) {
        SubscriptionManager from = SubscriptionManager.from(context);
        if (from == null) {
            return null;
        }
        List<SubscriptionInfo> activeSubscriptionInfoList = from.getActiveSubscriptionInfoList();
        if (activeSubscriptionInfoList != null) {
            int defaultSubscriptionId = SubscriptionManager.getDefaultSubscriptionId();
            c.a("utils", "getInfoFromSim, default id = " + defaultSubscriptionId);
            for (SubscriptionInfo subscriptionInfo : activeSubscriptionInfoList) {
                if (defaultSubscriptionId == subscriptionInfo.getSubscriptionId()) {
                    c.a("utils", "sid = " + subscriptionInfo.getSimSlotIndex());
                    return new String[]{String.valueOf(subscriptionInfo.getMcc()), String.valueOf(subscriptionInfo.getMnc())};
                }
            }
        } else {
            c.a("utils", "list is null");
        }
        return null;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String t() {
        String locale = Locale.getDefault().toString();
        if (locale.contains("#Hant")) {
            locale = "zh_TW";
        } else if (locale.contains("#Hans")) {
            locale = "zh_CN";
        } else if (!ReleaseNote.mNotSeparateLanguage.contains(locale)) {
            locale = locale.split("_")[0];
            if ("pt".equals(locale)) {
                locale = "pt_PT";
            }
        }
        return !ReleaseNote.mSupportedLanguages.contains(locale) ? ReleaseNote.DEFAULT_LANGUAGE : locale;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static Drawable u(Context context) {
        return (!a0(context) || "1".equalsIgnoreCase(e.c("ro.vendor.asus.beta", "0"))) ? S(context) ? f.a.b(context, R.drawable.ic_rog_logo) : (b0() && "IN".equals(j())) ? f.a.b(context, R.drawable.ic_asus_logo) : Q() ? f.a.b(context, R.drawable.ic_zen_fone_logo_v1) : f.a.b(context, R.drawable.ic_zen_fone_logo) : f.a.b(context, R.drawable.image_qualcomm);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String v(long j7) {
        double d7 = (j7 / 1024.0d) / 1024.0d;
        if (d7 <= 0.0d) {
            d7 = 0.0d;
        }
        return new DecimalFormat("###,###,###.##").format(d7);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static PayloadInfo w(CheckFotaBean checkFotaBean, UpdateConfig updateConfig) {
        if (checkFotaBean == null || updateConfig == null) {
            return new PayloadInfo();
        }
        long j7 = 0;
        long j8 = 0;
        for (int i7 = 0; i7 < updateConfig.getAb_config().getProperty_files().length; i7++) {
            if ("payload.bin".equalsIgnoreCase(updateConfig.getAb_config().getProperty_files()[i7].getFilename())) {
                j8 = updateConfig.getAb_config().getProperty_files()[i7].getSize();
                j7 = updateConfig.getAb_config().getProperty_files()[i7].getOffset();
            }
        }
        String str = "FILE_HASH=" + updateConfig.getFile_hash();
        String str2 = "FILE_SIZE=" + updateConfig.getFile_size();
        String str3 = "METADATA_HASH=" + updateConfig.getMetadata_hash();
        String str4 = "METADATA_SIZE=" + updateConfig.getMetadata_size();
        String powerwash = updateConfig.getPowerwash();
        String str5 = (powerwash == null || "".equalsIgnoreCase(powerwash)) ? "" : "POWERWASH=" + powerwash;
        String priority = checkFotaBean.getPriority();
        if (updateConfig.getDowngradePkg()) {
            priority = "downgrade";
        }
        return new PayloadInfo(priority, updateConfig.getName(), updateConfig.getUrl(), j7, Long.parseLong(updateConfig.getSize()), j8, str, str2, str3, str4, str5, updateConfig.getFtp_server(), updateConfig.getAndroidversion());
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String x(int i7) {
        if (i7 != 2) {
            if (i7 != 3) {
                if (i7 != 4) {
                    if (i7 != 6) {
                        if (i7 != 7) {
                            if (i7 != 8) {
                                switch (i7) {
                                    case 4760:
                                        break;
                                    case 4761:
                                        break;
                                    case 4762:
                                        break;
                                    case 4763:
                                        break;
                                    case 4764:
                                        break;
                                    case 4765:
                                        break;
                                    default:
                                        return SchedulerSupport.NONE;
                                }
                            }
                            return "extreme_power_saving_on";
                        }
                        return "timeout";
                    }
                    return "screen_not_off";
                }
                return "low_battery";
            }
            return "mobile_data";
        }
        return "no_connection";
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    public static String y() {
        String c7 = e.c("ro.build.version.release", "Unknow");
        String c8 = c(i("Unknow"));
        String c9 = e.c("ro.vendor.product.carrier", "Unknow");
        if ("Unknow".equals(c9)) {
            c9 = e.c("ro.product.carrier", "Unknow");
        }
        if (k0(c9)) {
            c9 = e.c("ro.product.locale.region", "Unknow") + "-" + g.f() + "-" + e.c("ro.product.name", "Unknow");
        }
        String c10 = e.c("asus.build.sub.version", "Unknow");
        if (c10 == null || "Unknow".equals(c10)) {
            c10 = e.c("vendor.asus.build.sub.version", "Unknow");
        }
        if ("Unknow".equals(c10)) {
            return c7 + ".." + c8 + ".." + c9;
        }
        return c7 + ".." + c8 + ".." + c9 + ".." + c10;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    private static DateFormat z(Context context) {
        String string = Settings.System.getString(context.getContentResolver(), "date_format");
        if (TextUtils.isEmpty(string)) {
            string = android.text.format.DateFormat.getBestDateTimePattern(Locale.getDefault(), "yyyyMMdd");
            if (TextUtils.isEmpty(string)) {
                string = "MM-dd-yyyy";
            }
        }
        String replaceAll = string.replaceAll("-", "/").replaceAll("\\.", "/");
        try {
            return new SimpleDateFormat(replaceAll);
        } catch (IllegalArgumentException unused) {
            c.a("utils", "><><><><>< Get format from Settings fail : " + replaceAll);
            return new SimpleDateFormat("MM/dd/yyyy");
        }
    }
}

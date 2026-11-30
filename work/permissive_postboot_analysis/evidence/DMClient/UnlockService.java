package com.asus.dm.c2dm;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.PowerManager;
import android.text.TextUtils;
import android.util.Log;
import e2.e;
import e2.g;
import e2.h;
import i2.a;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/* loaded from: classes.dex */
public class UnlockService extends Service {

    /* renamed from: a, reason: collision with root package name */
    private final a.AbstractBinderC0096a f4767a = new a();

    private class a extends a.AbstractBinderC0096a {
        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String D() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.i(UnlockService.this.getApplicationContext(), 1);
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public void E0(String str) {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                ((PowerManager) UnlockService.this.getApplicationContext().getSystemService("power")).reboot(str);
            }
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String J0() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.j();
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public boolean V() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return h.K();
            }
            return false;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String j() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.g();
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String k() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.b();
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String q0() {
            if (!h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return null;
            }
            String b7 = e.b("ro.vendor.isn");
            return TextUtils.isEmpty(b7) ? e.b("ro.isn") : b7;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String t() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.i(UnlockService.this.getApplicationContext(), 0);
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        @Override // i2.a
        public String u0() {
            if (h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return g.c();
            }
            return null;
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
        /* JADX WARN: Removed duplicated region for block: B:49:0x00b1 A[EXC_TOP_SPLITTER, SYNTHETIC] */
        @Override // i2.a
        /*
            Code decompiled incorrectly, please refer to instructions dump.
        */
        public boolean w0(byte[] bArr) {
            FileOutputStream fileOutputStream;
            Throwable th;
            IOException e7;
            if (!h.Z(UnlockService.this.getApplicationContext(), Binder.getCallingUid())) {
                return false;
            }
            try {
                fileOutputStream = new FileOutputStream(new File("/ADF/asuskey.bin"));
                try {
                    try {
                        fileOutputStream.write(bArr);
                        try {
                            fileOutputStream.close();
                        } catch (IOException e8) {
                            Log.e("AsusUnlockService", "close failed by " + e8);
                            e8.printStackTrace();
                        }
                        e.d("sys.debug.write.asuskey", "1");
                        int i7 = 0;
                        do {
                            String b7 = e.b("vendor.debug.asuskey.ready");
                            if (!TextUtils.isEmpty(b7) && "1".equals(b7)) {
                                break;
                            }
                            i7++;
                            try {
                                Thread.sleep(1000L);
                            } catch (InterruptedException unused) {
                            }
                        } while (i7 < 5);
                        if (i7 >= 5) {
                            Log.e("AsusUnlockService", "writeSignKey timeout");
                            return false;
                        }
                        Log.e("AsusUnlockService", "writeSignKey done");
                        return true;
                    } catch (IOException e9) {
                        e7 = e9;
                        Log.e("AsusUnlockService", "writeSignKey failed by " + e7);
                        if (fileOutputStream != null) {
                            try {
                                fileOutputStream.close();
                            } catch (IOException e10) {
                                Log.e("AsusUnlockService", "close failed by " + e10);
                                e10.printStackTrace();
                            }
                        }
                        return false;
                    }
                } catch (Throwable th2) {
                    th = th2;
                    if (fileOutputStream != null) {
                        try {
                            fileOutputStream.close();
                        } catch (IOException e11) {
                            Log.e("AsusUnlockService", "close failed by " + e11);
                            e11.printStackTrace();
                        }
                    }
                    throw th;
                }
            } catch (IOException e12) {
                fileOutputStream = null;
                e7 = e12;
            } catch (Throwable th3) {
                fileOutputStream = null;
                th = th3;
                if (fileOutputStream != null) {
                }
                throw th;
            }
        }

        /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 2 */
        private a() {
        }
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    @Override // android.app.Service
    public IBinder onBind(Intent intent) {
        Log.i("AsusUnlockService", "onBind = " + intent);
        return this.f4767a;
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    @Override // android.app.Service
    public void onCreate() {
        super.onCreate();
        Log.d("AsusUnlockService", "onCreate");
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    @Override // android.app.Service
    public void onRebind(Intent intent) {
        super.onRebind(intent);
        Log.i("AsusUnlockService", "onRebind = " + intent);
    }

    /* JADX DEBUG: Don't trust debug lines info. Lines numbers was adjusted: min line is 1 */
    @Override // android.app.Service
    public boolean onUnbind(Intent intent) {
        Log.i("AsusUnlockService", "onUnbind = " + intent);
        return super.onUnbind(intent);
    }
}

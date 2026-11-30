package com.asus.dm.c2dm;

/* loaded from: classes.dex */
public class UnlockService extends android.app.Service {

    /* renamed from: a, reason: collision with root package name */
    private final i2.a.AbstractBinderC0096a f4767a;

    private class a extends i2.a.AbstractBinderC0096a {

        /* renamed from: a, reason: collision with root package name */
        final /* synthetic */ com.asus.dm.c2dm.UnlockService f4768a;

        private a(com.asus.dm.c2dm.UnlockService r1) {
                r0 = this;
                r0.f4768a = r1
                r0.<init>()
                return
        }

        /* synthetic */ a(com.asus.dm.c2dm.UnlockService r1, m1.a r2) {
                r0 = this;
                r0.<init>(r1)
                return
        }

        @Override // i2.a
        public java.lang.String D() {
                r2 = this;
                com.asus.dm.c2dm.UnlockService r0 = r2.f4768a
                android.content.Context r0 = r0.getApplicationContext()
                int r1 = android.os.Binder.getCallingUid()
                boolean r0 = e2.h.Z(r0, r1)
                if (r0 != 0) goto L12
                r2 = 0
                return r2
            L12:
                com.asus.dm.c2dm.UnlockService r2 = r2.f4768a
                android.content.Context r2 = r2.getApplicationContext()
                r0 = 1
                java.lang.String r2 = e2.g.i(r2, r0)
                return r2
        }

        @Override // i2.a
        public void E0(java.lang.String r3) {
                r2 = this;
                com.asus.dm.c2dm.UnlockService r0 = r2.f4768a
                android.content.Context r0 = r0.getApplicationContext()
                int r1 = android.os.Binder.getCallingUid()
                boolean r0 = e2.h.Z(r0, r1)
                if (r0 != 0) goto L11
                return
            L11:
                com.asus.dm.c2dm.UnlockService r2 = r2.f4768a
                android.content.Context r2 = r2.getApplicationContext()
                java.lang.String r0 = "power"
                java.lang.Object r2 = r2.getSystemService(r0)
                android.os.PowerManager r2 = (android.os.PowerManager) r2
                r2.reboot(r3)
                return
        }

        @Override // i2.a
        public java.lang.String J0() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                java.lang.String r1 = e2.g.j()
                return r1
        }

        @Override // i2.a
        public boolean V() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                boolean r1 = e2.h.K()
                return r1
        }

        @Override // i2.a
        public java.lang.String j() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                java.lang.String r1 = e2.g.g()
                return r1
        }

        @Override // i2.a
        public java.lang.String k() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                java.lang.String r1 = e2.g.b()
                return r1
        }

        @Override // i2.a
        public java.lang.String q0() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                java.lang.String r1 = "ro.vendor.isn"
                java.lang.String r1 = e2.e.b(r1)
                boolean r0 = android.text.TextUtils.isEmpty(r1)
                if (r0 == 0) goto L24
                java.lang.String r1 = "ro.isn"
                java.lang.String r1 = e2.e.b(r1)
            L24:
                return r1
        }

        @Override // i2.a
        public java.lang.String t() {
                r2 = this;
                com.asus.dm.c2dm.UnlockService r0 = r2.f4768a
                android.content.Context r0 = r0.getApplicationContext()
                int r1 = android.os.Binder.getCallingUid()
                boolean r0 = e2.h.Z(r0, r1)
                if (r0 != 0) goto L12
                r2 = 0
                return r2
            L12:
                com.asus.dm.c2dm.UnlockService r2 = r2.f4768a
                android.content.Context r2 = r2.getApplicationContext()
                r0 = 0
                java.lang.String r2 = e2.g.i(r2, r0)
                return r2
        }

        @Override // i2.a
        public java.lang.String u0() {
                r1 = this;
                com.asus.dm.c2dm.UnlockService r1 = r1.f4768a
                android.content.Context r1 = r1.getApplicationContext()
                int r0 = android.os.Binder.getCallingUid()
                boolean r1 = e2.h.Z(r1, r0)
                if (r1 != 0) goto L12
                r1 = 0
                return r1
            L12:
                java.lang.String r1 = e2.g.c()
                return r1
        }

        @Override // i2.a
        public boolean w0(byte[] r8) {
                r7 = this;
                java.lang.String r0 = "close failed by "
                java.lang.String r1 = "AsusUnlockService"
                com.asus.dm.c2dm.UnlockService r7 = r7.f4768a
                android.content.Context r7 = r7.getApplicationContext()
                int r2 = android.os.Binder.getCallingUid()
                boolean r7 = e2.h.Z(r7, r2)
                r2 = 0
                if (r7 != 0) goto L16
                return r2
            L16:
                r7 = 0
                java.io.File r3 = new java.io.File     // Catch: java.lang.Throwable -> L76 java.io.IOException -> L7a
                java.lang.String r4 = "/ADF/asuskey.bin"
                r3.<init>(r4)     // Catch: java.lang.Throwable -> L76 java.io.IOException -> L7a
                java.io.FileOutputStream r4 = new java.io.FileOutputStream     // Catch: java.lang.Throwable -> L76 java.io.IOException -> L7a
                r4.<init>(r3)     // Catch: java.lang.Throwable -> L76 java.io.IOException -> L7a
                r4.write(r8)     // Catch: java.io.IOException -> L74 java.lang.Throwable -> Lae
                r4.close()     // Catch: java.io.IOException -> L2a
                goto L40
            L2a:
                r7 = move-exception
                java.lang.StringBuilder r8 = new java.lang.StringBuilder
                r8.<init>()
                r8.append(r0)
                r8.append(r7)
                java.lang.String r8 = r8.toString()
                android.util.Log.e(r1, r8)
                r7.printStackTrace()
            L40:
                java.lang.String r7 = "sys.debug.write.asuskey"
                java.lang.String r8 = "1"
                e2.e.d(r7, r8)
                r7 = r2
            L48:
                java.lang.String r0 = "vendor.debug.asuskey.ready"
                java.lang.String r0 = e2.e.b(r0)
                boolean r3 = android.text.TextUtils.isEmpty(r0)
                r4 = 5
                if (r3 != 0) goto L5c
                boolean r0 = r8.equals(r0)
                if (r0 == 0) goto L5c
                goto L65
            L5c:
                int r7 = r7 + 1
                r5 = 1000(0x3e8, double:4.94E-321)
                java.lang.Thread.sleep(r5)     // Catch: java.lang.InterruptedException -> L63
            L63:
                if (r7 < r4) goto L48
            L65:
                if (r7 < r4) goto L6d
                java.lang.String r7 = "writeSignKey timeout"
                android.util.Log.e(r1, r7)
                return r2
            L6d:
                java.lang.String r7 = "writeSignKey done"
                android.util.Log.e(r1, r7)
                r7 = 1
                return r7
            L74:
                r7 = move-exception
                goto L7d
            L76:
                r8 = move-exception
                r4 = r7
                r7 = r8
                goto Laf
            L7a:
                r8 = move-exception
                r4 = r7
                r7 = r8
            L7d:
                java.lang.StringBuilder r8 = new java.lang.StringBuilder     // Catch: java.lang.Throwable -> Lae
                r8.<init>()     // Catch: java.lang.Throwable -> Lae
                java.lang.String r3 = "writeSignKey failed by "
                r8.append(r3)     // Catch: java.lang.Throwable -> Lae
                r8.append(r7)     // Catch: java.lang.Throwable -> Lae
                java.lang.String r7 = r8.toString()     // Catch: java.lang.Throwable -> Lae
                android.util.Log.e(r1, r7)     // Catch: java.lang.Throwable -> Lae
                if (r4 == 0) goto Lad
                r4.close()     // Catch: java.io.IOException -> L97
                goto Lad
            L97:
                r7 = move-exception
                java.lang.StringBuilder r8 = new java.lang.StringBuilder
                r8.<init>()
                r8.append(r0)
                r8.append(r7)
                java.lang.String r8 = r8.toString()
                android.util.Log.e(r1, r8)
                r7.printStackTrace()
            Lad:
                return r2
            Lae:
                r7 = move-exception
            Laf:
                if (r4 == 0) goto Lcb
                r4.close()     // Catch: java.io.IOException -> Lb5
                goto Lcb
            Lb5:
                r8 = move-exception
                java.lang.StringBuilder r2 = new java.lang.StringBuilder
                r2.<init>()
                r2.append(r0)
                r2.append(r8)
                java.lang.String r0 = r2.toString()
                android.util.Log.e(r1, r0)
                r8.printStackTrace()
            Lcb:
                throw r7
        }
    }

    public UnlockService() {
            r2 = this;
            r2.<init>()
            com.asus.dm.c2dm.UnlockService$a r0 = new com.asus.dm.c2dm.UnlockService$a
            r1 = 0
            r0.<init>(r2, r1)
            r2.f4767a = r0
            return
    }

    @Override // android.app.Service
    public android.os.IBinder onBind(android.content.Intent r3) {
            r2 = this;
            java.lang.StringBuilder r0 = new java.lang.StringBuilder
            r0.<init>()
            java.lang.String r1 = "onBind = "
            r0.append(r1)
            r0.append(r3)
            java.lang.String r3 = r0.toString()
            java.lang.String r0 = "AsusUnlockService"
            android.util.Log.i(r0, r3)
            i2.a$a r2 = r2.f4767a
            return r2
    }

    @Override // android.app.Service
    public void onCreate() {
            r1 = this;
            super.onCreate()
            java.lang.String r1 = "AsusUnlockService"
            java.lang.String r0 = "onCreate"
            android.util.Log.d(r1, r0)
            return
    }

    @Override // android.app.Service
    public void onRebind(android.content.Intent r2) {
            r1 = this;
            super.onRebind(r2)
            java.lang.StringBuilder r1 = new java.lang.StringBuilder
            r1.<init>()
            java.lang.String r0 = "onRebind = "
            r1.append(r0)
            r1.append(r2)
            java.lang.String r1 = r1.toString()
            java.lang.String r2 = "AsusUnlockService"
            android.util.Log.i(r2, r1)
            return
    }

    @Override // android.app.Service
    public boolean onUnbind(android.content.Intent r3) {
            r2 = this;
            java.lang.StringBuilder r0 = new java.lang.StringBuilder
            r0.<init>()
            java.lang.String r1 = "onUnbind = "
            r0.append(r1)
            r0.append(r3)
            java.lang.String r0 = r0.toString()
            java.lang.String r1 = "AsusUnlockService"
            android.util.Log.i(r1, r0)
            boolean r2 = super.onUnbind(r3)
            return r2
    }
}

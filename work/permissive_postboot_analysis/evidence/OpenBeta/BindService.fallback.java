package com.asus.openbeta2.utils;

/* loaded from: classes.dex */
public class BindService {
    private static final java.lang.String TAG = "OpenBeta->BindService";
    private static com.asus.openbeta2.utils.BindService mInstance;
    private final android.content.Context context;
    private final android.os.IBinder.DeathRecipient mDeathRecipient;
    private com.asus.unlockservice.IAsusUnlockService mUnlockService;
    private final android.content.ServiceConnection serviceConnection;



    private BindService(android.content.Context r2) {
            r1 = this;
            r1.<init>()
            r0 = 0
            r1.mUnlockService = r0
            com.asus.openbeta2.utils.BindService$1 r0 = new com.asus.openbeta2.utils.BindService$1
            r0.<init>(r1)
            r1.serviceConnection = r0
            com.asus.openbeta2.utils.BindService$2 r0 = new com.asus.openbeta2.utils.BindService$2
            r0.<init>(r1)
            r1.mDeathRecipient = r0
            r1.context = r2
            r1.unlockService(r2)
            return
    }

    static /* synthetic */ com.asus.unlockservice.IAsusUnlockService access$000(com.asus.openbeta2.utils.BindService r0) {
            com.asus.unlockservice.IAsusUnlockService r0 = r0.mUnlockService
            return r0
    }

    static /* synthetic */ com.asus.unlockservice.IAsusUnlockService access$002(com.asus.openbeta2.utils.BindService r0, com.asus.unlockservice.IAsusUnlockService r1) {
            r0.mUnlockService = r1
            return r1
    }

    static /* synthetic */ android.os.IBinder.DeathRecipient access$100(com.asus.openbeta2.utils.BindService r0) {
            android.os.IBinder$DeathRecipient r0 = r0.mDeathRecipient
            return r0
    }

    static /* synthetic */ android.content.Context access$200(com.asus.openbeta2.utils.BindService r0) {
            android.content.Context r0 = r0.context
            return r0
    }

    static /* synthetic */ void access$300(com.asus.openbeta2.utils.BindService r0, android.content.Context r1) {
            r0.unlockService(r1)
            return
    }

    public static com.asus.openbeta2.utils.BindService getInstance() {
            com.asus.openbeta2.utils.BindService r0 = com.asus.openbeta2.utils.BindService.mInstance
            if (r0 == 0) goto L5
            return r0
        L5:
            r0 = 0
            return r0
    }

    public static com.asus.openbeta2.utils.BindService getInstance(android.content.Context r1) {
            com.asus.openbeta2.utils.BindService r0 = com.asus.openbeta2.utils.BindService.mInstance
            if (r0 != 0) goto Lb
            com.asus.openbeta2.utils.BindService r0 = new com.asus.openbeta2.utils.BindService
            r0.<init>(r1)
            com.asus.openbeta2.utils.BindService.mInstance = r0
        Lb:
            com.asus.openbeta2.utils.BindService r1 = com.asus.openbeta2.utils.BindService.mInstance
            return r1
    }

    private void unlockService(android.content.Context r6) {
            r5 = this;
            java.lang.String r0 = "OpenBeta->BindService"
            java.lang.String r1 = "unlockService Bind"
            android.util.Log.d(r0, r1)
            java.lang.StringBuilder r1 = new java.lang.StringBuilder
            r1.<init>()
            java.lang.String r2 = "mUnlockService == null ? "
            java.lang.StringBuilder r1 = r1.append(r2)
            com.asus.unlockservice.IAsusUnlockService r2 = r5.mUnlockService
            if (r2 != 0) goto L19
            java.lang.String r2 = "yes"
            goto L1b
        L19:
            java.lang.String r2 = "no"
        L1b:
            java.lang.StringBuilder r1 = r1.append(r2)
            java.lang.String r1 = r1.toString()
            android.util.Log.d(r0, r1)
            android.content.Intent r1 = new android.content.Intent
            r1.<init>()
            java.lang.String r2 = "com.asus.dm"
            android.content.Intent r1 = r1.setPackage(r2)
            android.content.ComponentName r3 = new android.content.ComponentName
            java.lang.String r4 = "com.asus.dm.c2dm.UnlockService"
            r3.<init>(r2, r4)
            android.content.Intent r1 = r1.setComponent(r3)
            android.content.ServiceConnection r5 = r5.serviceConnection
            r2 = 1
            boolean r5 = r6.bindService(r1, r5, r2)
            java.lang.StringBuilder r6 = new java.lang.StringBuilder
            r6.<init>()
            java.lang.String r1 = "Bind Service Success ? "
            java.lang.StringBuilder r6 = r6.append(r1)
            java.lang.StringBuilder r5 = r6.append(r5)
            java.lang.String r5 = r5.toString()
            android.util.Log.d(r0, r5)
            return
    }

    public com.asus.unlockservice.IAsusUnlockService getUnlockService() {
            r0 = this;
            com.asus.unlockservice.IAsusUnlockService r0 = r0.mUnlockService
            return r0
    }
}

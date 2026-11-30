package com.asus.openbeta2.utils;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.RemoteException;
import android.util.Log;
import com.asus.unlockservice.IAsusUnlockService;

/* loaded from: classes.dex */
public class BindService {
    private static final String TAG = "OpenBeta->BindService";
    private static BindService mInstance;
    private final Context context;
    private IAsusUnlockService mUnlockService = null;
    private final ServiceConnection serviceConnection = new ServiceConnection() { // from class: com.asus.openbeta2.utils.BindService.1
        @Override // android.content.ServiceConnection
        public void onServiceConnected(ComponentName name, IBinder service) {
            Log.d(BindService.TAG, "unlockService connected");
            BindService.this.mUnlockService = IAsusUnlockService.Stub.asInterface(service);
            Utils.getInstance().syncData();
            try {
                service.linkToDeath(BindService.this.mDeathRecipient, 0);
                Log.d(BindService.TAG, "link to DeathRecipient");
            } catch (RemoteException e) {
                Log.e(BindService.TAG, e.toString());
            }
        }

        @Override // android.content.ServiceConnection
        public void onServiceDisconnected(ComponentName name) {
            Log.d(BindService.TAG, "unlockService Disconnected");
        }

        @Override // android.content.ServiceConnection
        public void onNullBinding(ComponentName name) {
            Log.d(BindService.TAG, "unlockService NullBinding");
        }

        @Override // android.content.ServiceConnection
        public void onBindingDied(ComponentName name) {
            Log.d(BindService.TAG, "unlockService BindingDied");
        }
    };
    private final IBinder.DeathRecipient mDeathRecipient = new IBinder.DeathRecipient() { // from class: com.asus.openbeta2.utils.BindService.2
        @Override // android.os.IBinder.DeathRecipient
        public void binderDied() {
            Log.e(BindService.TAG, "binderDied");
            if (BindService.this.mUnlockService != null) {
                BindService.this.mUnlockService.asBinder().unlinkToDeath(BindService.this.mDeathRecipient, 0);
                BindService.this.mUnlockService = null;
            }
            BindService bindService = BindService.this;
            bindService.unlockService(bindService.context);
        }
    };

    public static BindService getInstance(Context context) {
        if (mInstance == null) {
            mInstance = new BindService(context);
        }
        return mInstance;
    }

    public static BindService getInstance() {
        BindService bindService = mInstance;
        if (bindService != null) {
            return bindService;
        }
        return null;
    }

    public IAsusUnlockService getUnlockService() {
        return this.mUnlockService;
    }

    private BindService(Context context) {
        this.context = context;
        unlockService(context);
    }

    /* JADX INFO: Access modifiers changed from: private */
    public void unlockService(final Context context) {
        Log.d(TAG, "unlockService Bind");
        Log.d(TAG, "mUnlockService == null ? " + (this.mUnlockService == null ? "yes" : "no"));
        Log.d(TAG, "Bind Service Success ? " + context.bindService(new Intent().setPackage("com.asus.dm").setComponent(new ComponentName("com.asus.dm", "com.asus.dm.c2dm.UnlockService")), this.serviceConnection, 1));
    }
}

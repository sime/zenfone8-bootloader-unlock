package com.asus.unlockservice;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.RemoteException;

/* loaded from: classes.dex */
public interface IAsusUnlockService extends IInterface {

    public static class Default implements IAsusUnlockService {
        @Override // android.os.IInterface
        public IBinder asBinder() {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public String getCarrier() throws RemoteException {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public String getIMEI() throws RemoteException {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public String getIMEI2() throws RemoteException {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public String getISN() throws RemoteException {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public String getSSN() throws RemoteException {
            return null;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public boolean isCNSKU() throws RemoteException {
            return false;
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public void reboot(String reason) throws RemoteException {
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public boolean writeSignKey(byte[] signKey) throws RemoteException {
            return false;
        }
    }

    String getCarrier() throws RemoteException;

    String getIMEI() throws RemoteException;

    String getIMEI2() throws RemoteException;

    String getISN() throws RemoteException;

    String getSSN() throws RemoteException;

    boolean isCNSKU() throws RemoteException;

    void reboot(String reason) throws RemoteException;

    boolean writeSignKey(byte[] signKey) throws RemoteException;

    public static abstract class Stub extends Binder implements IAsusUnlockService {
        private static final String DESCRIPTOR = "com.asus.unlockservice.IAsusUnlockService";
        static final int TRANSACTION_getCarrier = 5;
        static final int TRANSACTION_getIMEI = 3;
        static final int TRANSACTION_getIMEI2 = 4;
        static final int TRANSACTION_getISN = 1;
        static final int TRANSACTION_getSSN = 2;
        static final int TRANSACTION_isCNSKU = 6;
        static final int TRANSACTION_reboot = 8;
        static final int TRANSACTION_writeSignKey = 7;

        @Override // android.os.IInterface
        public IBinder asBinder() {
            return this;
        }

        public Stub() {
            attachInterface(this, DESCRIPTOR);
        }

        public static IAsusUnlockService asInterface(IBinder obj) {
            if (obj == null) {
                return null;
            }
            IInterface queryLocalInterface = obj.queryLocalInterface(DESCRIPTOR);
            if (queryLocalInterface != null && (queryLocalInterface instanceof IAsusUnlockService)) {
                return (IAsusUnlockService) queryLocalInterface;
            }
            return new Proxy(obj);
        }

        @Override // android.os.Binder
        public boolean onTransact(int i, Parcel parcel, Parcel parcel2, int i2) throws RemoteException {
            if (i == 1598968902) {
                parcel2.writeString(DESCRIPTOR);
                return true;
            }
            switch (i) {
                case 1:
                    parcel.enforceInterface(DESCRIPTOR);
                    String isn = getISN();
                    parcel2.writeNoException();
                    parcel2.writeString(isn);
                    return true;
                case 2:
                    parcel.enforceInterface(DESCRIPTOR);
                    String ssn = getSSN();
                    parcel2.writeNoException();
                    parcel2.writeString(ssn);
                    return true;
                case 3:
                    parcel.enforceInterface(DESCRIPTOR);
                    String imei = getIMEI();
                    parcel2.writeNoException();
                    parcel2.writeString(imei);
                    return true;
                case 4:
                    parcel.enforceInterface(DESCRIPTOR);
                    String imei2 = getIMEI2();
                    parcel2.writeNoException();
                    parcel2.writeString(imei2);
                    return true;
                case 5:
                    parcel.enforceInterface(DESCRIPTOR);
                    String carrier = getCarrier();
                    parcel2.writeNoException();
                    parcel2.writeString(carrier);
                    return true;
                case 6:
                    parcel.enforceInterface(DESCRIPTOR);
                    boolean isCNSKU = isCNSKU();
                    parcel2.writeNoException();
                    parcel2.writeInt(isCNSKU ? 1 : 0);
                    return true;
                case 7:
                    parcel.enforceInterface(DESCRIPTOR);
                    boolean writeSignKey = writeSignKey(parcel.createByteArray());
                    parcel2.writeNoException();
                    parcel2.writeInt(writeSignKey ? 1 : 0);
                    return true;
                case 8:
                    parcel.enforceInterface(DESCRIPTOR);
                    reboot(parcel.readString());
                    parcel2.writeNoException();
                    return true;
                default:
                    return super.onTransact(i, parcel, parcel2, i2);
            }
        }

        private static class Proxy implements IAsusUnlockService {
            public static IAsusUnlockService sDefaultImpl;
            private IBinder mRemote;

            public String getInterfaceDescriptor() {
                return Stub.DESCRIPTOR;
            }

            Proxy(IBinder remote) {
                this.mRemote = remote;
            }

            @Override // android.os.IInterface
            public IBinder asBinder() {
                return this.mRemote;
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public String getISN() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(1, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().getISN();
                    }
                    obtain2.readException();
                    return obtain2.readString();
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public String getSSN() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(2, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().getSSN();
                    }
                    obtain2.readException();
                    return obtain2.readString();
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public String getIMEI() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(3, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().getIMEI();
                    }
                    obtain2.readException();
                    return obtain2.readString();
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public String getIMEI2() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(4, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().getIMEI2();
                    }
                    obtain2.readException();
                    return obtain2.readString();
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public String getCarrier() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(5, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().getCarrier();
                    }
                    obtain2.readException();
                    return obtain2.readString();
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public boolean isCNSKU() throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    if (!this.mRemote.transact(6, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().isCNSKU();
                    }
                    obtain2.readException();
                    return obtain2.readInt() != 0;
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public boolean writeSignKey(byte[] signKey) throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    obtain.writeByteArray(signKey);
                    if (!this.mRemote.transact(7, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        return Stub.getDefaultImpl().writeSignKey(signKey);
                    }
                    obtain2.readException();
                    return obtain2.readInt() != 0;
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public void reboot(String reason) throws RemoteException {
                Parcel obtain = Parcel.obtain();
                Parcel obtain2 = Parcel.obtain();
                try {
                    obtain.writeInterfaceToken(Stub.DESCRIPTOR);
                    obtain.writeString(reason);
                    if (!this.mRemote.transact(8, obtain, obtain2, 0) && Stub.getDefaultImpl() != null) {
                        Stub.getDefaultImpl().reboot(reason);
                    } else {
                        obtain2.readException();
                    }
                } finally {
                    obtain2.recycle();
                    obtain.recycle();
                }
            }
        }

        public static boolean setDefaultImpl(IAsusUnlockService impl) {
            if (Proxy.sDefaultImpl != null) {
                throw new IllegalStateException("setDefaultImpl() called twice");
            }
            if (impl == null) {
                return false;
            }
            Proxy.sDefaultImpl = impl;
            return true;
        }

        public static IAsusUnlockService getDefaultImpl() {
            return Proxy.sDefaultImpl;
        }
    }
}

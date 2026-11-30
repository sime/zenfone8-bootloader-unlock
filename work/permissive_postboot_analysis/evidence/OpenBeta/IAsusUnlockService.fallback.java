package com.asus.unlockservice;

/* loaded from: classes.dex */
public interface IAsusUnlockService extends android.os.IInterface {

    public static class Default implements com.asus.unlockservice.IAsusUnlockService {
        public Default() {
                r0 = this;
                r0.<init>()
                return
        }

        @Override // android.os.IInterface
        public android.os.IBinder asBinder() {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public java.lang.String getCarrier() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public java.lang.String getIMEI() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public java.lang.String getIMEI2() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public java.lang.String getISN() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public java.lang.String getSSN() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public boolean isCNSKU() throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public void reboot(java.lang.String r1) throws android.os.RemoteException {
                r0 = this;
                return
        }

        @Override // com.asus.unlockservice.IAsusUnlockService
        public boolean writeSignKey(byte[] r1) throws android.os.RemoteException {
                r0 = this;
                r0 = 0
                return r0
        }
    }

    public static abstract class Stub extends android.os.Binder implements com.asus.unlockservice.IAsusUnlockService {
        private static final java.lang.String DESCRIPTOR = "com.asus.unlockservice.IAsusUnlockService";
        static final int TRANSACTION_getCarrier = 5;
        static final int TRANSACTION_getIMEI = 3;
        static final int TRANSACTION_getIMEI2 = 4;
        static final int TRANSACTION_getISN = 1;
        static final int TRANSACTION_getSSN = 2;
        static final int TRANSACTION_isCNSKU = 6;
        static final int TRANSACTION_reboot = 8;
        static final int TRANSACTION_writeSignKey = 7;

        private static class Proxy implements com.asus.unlockservice.IAsusUnlockService {
            public static com.asus.unlockservice.IAsusUnlockService sDefaultImpl;
            private android.os.IBinder mRemote;

            Proxy(android.os.IBinder r1) {
                    r0 = this;
                    r0.<init>()
                    r0.mRemote = r1
                    return
            }

            @Override // android.os.IInterface
            public android.os.IBinder asBinder() {
                    r0 = this;
                    android.os.IBinder r0 = r0.mRemote
                    return r0
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public java.lang.String getCarrier() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3a
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3a
                    r2 = 5
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3a
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r4.getCarrier()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r1.readString()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L3a:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public java.lang.String getIMEI() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3a
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3a
                    r2 = 3
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3a
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r4.getIMEI()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r1.readString()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L3a:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public java.lang.String getIMEI2() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3a
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3a
                    r2 = 4
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3a
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r4.getIMEI2()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r1.readString()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L3a:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public java.lang.String getISN() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3a
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3a
                    r2 = 1
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3a
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r4.getISN()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r1.readString()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L3a:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            public java.lang.String getInterfaceDescriptor() {
                    r0 = this;
                    java.lang.String r0 = "com.asus.unlockservice.IAsusUnlockService"
                    return r0
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public java.lang.String getSSN() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3a
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3a
                    r2 = 2
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3a
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r4.getSSN()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3a
                    java.lang.String r4 = r1.readString()     // Catch: java.lang.Throwable -> L3a
                    r1.recycle()
                    r0.recycle()
                    return r4
                L3a:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public boolean isCNSKU() throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L3d
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L3d
                    r2 = 6
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L3d
                    if (r4 != 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3d
                    if (r4 == 0) goto L2c
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L3d
                    boolean r4 = r4.isCNSKU()     // Catch: java.lang.Throwable -> L3d
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2c:
                    r1.readException()     // Catch: java.lang.Throwable -> L3d
                    int r4 = r1.readInt()     // Catch: java.lang.Throwable -> L3d
                    if (r4 == 0) goto L36
                    r3 = 1
                L36:
                    r1.recycle()
                    r0.recycle()
                    return r3
                L3d:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public void reboot(java.lang.String r5) throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L39
                    r0.writeString(r5)     // Catch: java.lang.Throwable -> L39
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L39
                    r2 = 8
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L39
                    if (r4 != 0) goto L2f
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L39
                    if (r4 == 0) goto L2f
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L39
                    r4.reboot(r5)     // Catch: java.lang.Throwable -> L39
                    r1.recycle()
                    r0.recycle()
                    return
                L2f:
                    r1.readException()     // Catch: java.lang.Throwable -> L39
                    r1.recycle()
                    r0.recycle()
                    return
                L39:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }

            @Override // com.asus.unlockservice.IAsusUnlockService
            public boolean writeSignKey(byte[] r5) throws android.os.RemoteException {
                    r4 = this;
                    android.os.Parcel r0 = android.os.Parcel.obtain()
                    android.os.Parcel r1 = android.os.Parcel.obtain()
                    java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                    r0.writeInterfaceToken(r2)     // Catch: java.lang.Throwable -> L40
                    r0.writeByteArray(r5)     // Catch: java.lang.Throwable -> L40
                    android.os.IBinder r4 = r4.mRemote     // Catch: java.lang.Throwable -> L40
                    r2 = 7
                    r3 = 0
                    boolean r4 = r4.transact(r2, r0, r1, r3)     // Catch: java.lang.Throwable -> L40
                    if (r4 != 0) goto L2f
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L40
                    if (r4 == 0) goto L2f
                    com.asus.unlockservice.IAsusUnlockService r4 = com.asus.unlockservice.IAsusUnlockService.Stub.getDefaultImpl()     // Catch: java.lang.Throwable -> L40
                    boolean r4 = r4.writeSignKey(r5)     // Catch: java.lang.Throwable -> L40
                    r1.recycle()
                    r0.recycle()
                    return r4
                L2f:
                    r1.readException()     // Catch: java.lang.Throwable -> L40
                    int r4 = r1.readInt()     // Catch: java.lang.Throwable -> L40
                    if (r4 == 0) goto L39
                    r3 = 1
                L39:
                    r1.recycle()
                    r0.recycle()
                    return r3
                L40:
                    r4 = move-exception
                    r1.recycle()
                    r0.recycle()
                    throw r4
            }
        }

        public Stub() {
                r1 = this;
                r1.<init>()
                java.lang.String r0 = "com.asus.unlockservice.IAsusUnlockService"
                r1.attachInterface(r1, r0)
                return
        }

        public static com.asus.unlockservice.IAsusUnlockService asInterface(android.os.IBinder r2) {
                if (r2 != 0) goto L4
                r2 = 0
                return r2
            L4:
                java.lang.String r0 = "com.asus.unlockservice.IAsusUnlockService"
                android.os.IInterface r0 = r2.queryLocalInterface(r0)
                if (r0 == 0) goto L13
                boolean r1 = r0 instanceof com.asus.unlockservice.IAsusUnlockService
                if (r1 == 0) goto L13
                com.asus.unlockservice.IAsusUnlockService r0 = (com.asus.unlockservice.IAsusUnlockService) r0
                return r0
            L13:
                com.asus.unlockservice.IAsusUnlockService$Stub$Proxy r0 = new com.asus.unlockservice.IAsusUnlockService$Stub$Proxy
                r0.<init>(r2)
                return r0
        }

        public static com.asus.unlockservice.IAsusUnlockService getDefaultImpl() {
                com.asus.unlockservice.IAsusUnlockService r0 = com.asus.unlockservice.IAsusUnlockService.Stub.Proxy.sDefaultImpl
                return r0
        }

        public static boolean setDefaultImpl(com.asus.unlockservice.IAsusUnlockService r1) {
                com.asus.unlockservice.IAsusUnlockService r0 = com.asus.unlockservice.IAsusUnlockService.Stub.Proxy.sDefaultImpl
                if (r0 != 0) goto Lc
                if (r1 == 0) goto La
                com.asus.unlockservice.IAsusUnlockService.Stub.Proxy.sDefaultImpl = r1
                r1 = 1
                return r1
            La:
                r1 = 0
                return r1
            Lc:
                java.lang.IllegalStateException r1 = new java.lang.IllegalStateException
                java.lang.String r0 = "setDefaultImpl() called twice"
                r1.<init>(r0)
                throw r1
        }

        @Override // android.os.IInterface
        public android.os.IBinder asBinder() {
                r0 = this;
                return r0
        }

        @Override // android.os.Binder
        public boolean onTransact(int r4, android.os.Parcel r5, android.os.Parcel r6, int r7) throws android.os.RemoteException {
                r3 = this;
                r0 = 1598968902(0x5f4e5446, float:1.4867585E19)
                r1 = 1
                java.lang.String r2 = "com.asus.unlockservice.IAsusUnlockService"
                if (r4 == r0) goto L84
                switch(r4) {
                    case 1: goto L76;
                    case 2: goto L68;
                    case 3: goto L5a;
                    case 4: goto L4c;
                    case 5: goto L3e;
                    case 6: goto L30;
                    case 7: goto L1e;
                    case 8: goto L10;
                    default: goto Lb;
                }
            Lb:
                boolean r3 = super.onTransact(r4, r5, r6, r7)
                return r3
            L10:
                r5.enforceInterface(r2)
                java.lang.String r4 = r5.readString()
                r3.reboot(r4)
                r6.writeNoException()
                return r1
            L1e:
                r5.enforceInterface(r2)
                byte[] r4 = r5.createByteArray()
                boolean r3 = r3.writeSignKey(r4)
                r6.writeNoException()
                r6.writeInt(r3)
                return r1
            L30:
                r5.enforceInterface(r2)
                boolean r3 = r3.isCNSKU()
                r6.writeNoException()
                r6.writeInt(r3)
                return r1
            L3e:
                r5.enforceInterface(r2)
                java.lang.String r3 = r3.getCarrier()
                r6.writeNoException()
                r6.writeString(r3)
                return r1
            L4c:
                r5.enforceInterface(r2)
                java.lang.String r3 = r3.getIMEI2()
                r6.writeNoException()
                r6.writeString(r3)
                return r1
            L5a:
                r5.enforceInterface(r2)
                java.lang.String r3 = r3.getIMEI()
                r6.writeNoException()
                r6.writeString(r3)
                return r1
            L68:
                r5.enforceInterface(r2)
                java.lang.String r3 = r3.getSSN()
                r6.writeNoException()
                r6.writeString(r3)
                return r1
            L76:
                r5.enforceInterface(r2)
                java.lang.String r3 = r3.getISN()
                r6.writeNoException()
                r6.writeString(r3)
                return r1
            L84:
                r6.writeString(r2)
                return r1
        }
    }

    java.lang.String getCarrier() throws android.os.RemoteException;

    java.lang.String getIMEI() throws android.os.RemoteException;

    java.lang.String getIMEI2() throws android.os.RemoteException;

    java.lang.String getISN() throws android.os.RemoteException;

    java.lang.String getSSN() throws android.os.RemoteException;

    boolean isCNSKU() throws android.os.RemoteException;

    void reboot(java.lang.String r1) throws android.os.RemoteException;

    boolean writeSignKey(byte[] r1) throws android.os.RemoteException;
}

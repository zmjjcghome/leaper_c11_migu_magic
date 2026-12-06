package com.leapermagic.magic.install;

import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.content.pm.PackageInstaller;
import android.os.Binder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;

import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * 以 shell(UID 2000) 身份运行的轻量 APK 安装器。
 *
 * <p>由 adb shell 通过 app_process 启动，例如：
 * <pre>
 * export CLASSPATH=/data/local/tmp/ShellInstaller.dex
 * app_process /system/framework com.leapermagic.magic.install.ShellInstaller /path/to.apk [packageName]
 * </pre>
 * 支持 {@code --probe}：只创建会话并校验 installReason 是否被保留，然后放弃会话。
 *
 * <p>实现要点：
 * <ul>
 *   <li>反射 {@code ActivityThread.systemMain()} / {@code getSystemContext()} 获取系统 Context，
 *       再 {@code createPackageContext("com.android.shell", 0)}，以 shell 包身份访问 PackageInstaller；</li>
 *   <li>会话参数：MODE_FULL_INSTALL + installReason=0x40（部分车机 ROM 的放行标记）
 *       + installFlags |= INSTALL_REPLACE_EXISTING；</li>
 *   <li>流式写入 APK，commit 后通过自定义 IIntentSender 等待安装结果。</li>
 * </ul>
 *
 * <p>该类只在 app_process 中通过 {@code CLASSPATH} 加载，不会作为普通 App 代码调用。
 * 部分方法在官方 public SDK 中属于 hidden API，因此统一使用反射，保证编译兼容。
 */
public final class ShellInstaller {

    private static final String SHELL_PACKAGE = "com.android.shell";

    /** 部分车机 ROM 用于放行安装的私有 installReason（0x40）。 */
    private static final int INSTALL_REASON_VENDOR_BYPASS = 0x40;

    /** PackageManager.INSTALL_REPLACE_EXISTING。 */
    private static final int INSTALL_FLAG_REPLACE_EXISTING = 0x00000002;

    /** 等待 PackageInstaller 安装结果的最长时间。 */
    private static final long RESULT_TIMEOUT_SECONDS = 180L;

    private static final int BUFFER_SIZE = 1024 * 1024;

    private static volatile PackageInstaller sInstaller;
    private static volatile int sSessionId = -1;

    private ShellInstaller() {
    }

    @SuppressWarnings("deprecation") // Looper.prepareMainLooper() 在 API 34 被标记 deprecated，但 app_process 下仍需调用
    public static void main(String[] args) {
        try {
            if (args.length < 1 || args.length > 2) {
                throw new IllegalArgumentException(
                        "Usage: ShellInstaller APK [PACKAGE] or ShellInstaller --probe");
            }

            boolean probe = "--probe".equals(args[0]);
            File apk = probe ? null : new File(args[0]);
            if (!probe && (!apk.isFile() || apk.length() == 0)) {
                throw new IllegalArgumentException("APK missing or empty: " + args[0]);
            }

            Looper.prepareMainLooper();

            PackageInstaller installer = shellContext().getPackageManager().getPackageInstaller();
            sInstaller = installer;

            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            // installReason 字段只在 Android 10+ 的 SessionParams 中存在；
            // Android 9 及更早版本没有该字段，忽略即可，不能因此让安装失败。
            boolean installReasonSupported = setInstallReason(params, INSTALL_REASON_VENDOR_BYPASS);
            if (!probe) {
                params.setSize(apk.length());
                if (args.length == 2) {
                    params.setAppPackageName(args[1]);
                }
            }
            addReplaceExistingFlag(params);

            int sessionId = installer.createSession(params);
            sSessionId = sessionId;
            out("SESSION_ID=" + sessionId);

            if (installReasonSupported) {
                // 部分 ROM 会丢弃 installReason，这里只作为提示，不能中断安装
                if (sessionKeepsInstallReason(installer, sessionId)) {
                    out("INSTALL_REASON=" + INSTALL_REASON_VENDOR_BYPASS + " VERIFIED");
                } else {
                    out("INSTALL_REASON_NOT_RETAINED (continue)");
                }
            } else {
                out("INSTALL_REASON_UNSUPPORTED (ignored)");
            }

            if (probe) {
                abandonSession(installer, sessionId);
                sSessionId = -1;
                out("PROBE_SUCCESS");
                System.exit(0);
            }

            install(installer, sessionId, apk);
        } catch (Throwable t) {
            fail(t);
        }
    }

    /**
     * 获取绑定了 "com.android.shell" 包身份的 Context，使 PackageInstaller 的调用方表现为 shell。
     */
    private static Context shellContext() throws Exception {
        Class<?> activityThreadClass = Class.forName("android.app.ActivityThread");
        Method systemMain = activityThreadClass.getDeclaredMethod("systemMain");
        systemMain.setAccessible(true);
        Object activityThread = systemMain.invoke(null);

        Method getSystemContext = activityThreadClass.getDeclaredMethod("getSystemContext");
        getSystemContext.setAccessible(true);
        Context systemContext = (Context) getSystemContext.invoke(activityThread);

        return systemContext.createPackageContext(SHELL_PACKAGE, 0);
    }

    private static void install(PackageInstaller installer, int sessionId, File apk)
            throws Exception {
        final ArrayBlockingQueue<Intent> resultQueue = new ArrayBlockingQueue<Intent>(1);
        IntentSender resultSender = createResultSender(resultQueue);

        PackageInstaller.Session session = installer.openSession(sessionId);
        try {
            FileInputStream input = new FileInputStream(apk);
            try {
                OutputStream output = session.openWrite("base.apk", 0L, apk.length());
                try {
                    byte[] buffer = new byte[BUFFER_SIZE];
                    long total = 0;
                    int lastPercent = -1;
                    int read;
                    while ((read = input.read(buffer)) != -1) {
                        output.write(buffer, 0, read);
                        total += read;
                        int percent = (int) ((100L * total) / apk.length());
                        if (percent / 10 != lastPercent / 10 || percent == 100) {
                            out("SESSION_WRITE=" + percent + "%");
                            lastPercent = percent;
                        }
                    }
                    session.fsync(output);
                } finally {
                    closeQuietly(output);
                }
            } finally {
                closeQuietly(input);
            }

            out("COMMIT_SESSION=" + sessionId);
            session.commit(resultSender);
        } finally {
            closeQuietly(session);
        }

        Intent result = resultQueue.poll(RESULT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        if (result == null) {
            throw new IllegalStateException("Timed out waiting for PackageInstaller result");
        }

        int status = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String message = result.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        out("INSTALL_STATUS=" + status + " " + message);
        if (status != PackageInstaller.STATUS_SUCCESS) {
            throw new IllegalStateException(
                    "PackageInstaller rejected install; status=" + status + " message=" + message);
        }

        sSessionId = -1;
        out("API64_INSTALL_SUCCESS");
        out("INSTALL_OK");
        System.exit(0);
    }

    /**
     * 构造一个本地 IIntentSender，用来接收 PackageInstaller commit 后的结果。
     */
    private static IntentSender createResultSender(final ArrayBlockingQueue<Intent> resultQueue) {
        Binder binder = new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                    throws RemoteException {
                if (code == 1598968902) { // INTERFACE_TRANSACTION
                    if (reply != null) {
                        reply.writeString("android.content.IIntentSender");
                    }
                    return true;
                }
                if (code == 1) { // IIntentSender.send
                    data.enforceInterface("android.content.IIntentSender");
                    data.readInt(); // result code
                    Intent intent = data.readInt() != 0
                            ? (Intent) Intent.CREATOR.createFromParcel(data)
                            : null;
                    if (intent != null) {
                        resultQueue.offer(intent);
                    }
                    if (reply != null) {
                        reply.writeNoException();
                    }
                    return true;
                }
                return super.onTransact(code, data, reply, flags);
            }
        };

        Parcel parcel = Parcel.obtain();
        try {
            parcel.writeStrongBinder(binder);
            parcel.setDataPosition(0);
            return (IntentSender) IntentSender.CREATOR.createFromParcel(parcel);
        } finally {
            parcel.recycle();
        }
    }


    private static boolean setInstallReason(PackageInstaller.SessionParams params, int reason) {
        try {
            Method method = PackageInstaller.SessionParams.class
                    .getDeclaredMethod("setInstallReason", int.class);
            method.setAccessible(true);
            method.invoke(params, Integer.valueOf(reason));
            return true;
        } catch (Throwable t) {
            // Android 9 及以下没有 installReason 字段，属于正常情况
            return false;
        }
    }

    private static void addReplaceExistingFlag(PackageInstaller.SessionParams params)
            throws Exception {
        Field field = PackageInstaller.SessionParams.class.getDeclaredField("installFlags");
        field.setAccessible(true);
        field.setInt(params, field.getInt(params) | INSTALL_FLAG_REPLACE_EXISTING);
    }

    private static boolean sessionKeepsInstallReason(PackageInstaller installer, int sessionId) {
        try {
            Method getSessionInfo = PackageInstaller.class
                    .getDeclaredMethod("getSessionInfo", int.class);
            getSessionInfo.setAccessible(true);
            Object info = getSessionInfo.invoke(installer, Integer.valueOf(sessionId));
            if (info == null) {
                return false;
            }
            Method getInstallReason = info.getClass().getDeclaredMethod("getInstallReason");
            getInstallReason.setAccessible(true);
            Object reason = getInstallReason.invoke(info);
            return reason instanceof Integer
                    && ((Integer) reason).intValue() == INSTALL_REASON_VENDOR_BYPASS;
        } catch (Throwable t) {
            // 老系统可能没有 SessionInfo#getInstallReason，当作“未保留”即可
            return false;
        }
    }

    private static void abandonSession(PackageInstaller installer, int sessionId)
            throws Exception {
        Method abandon = PackageInstaller.class.getDeclaredMethod("abandonSession", int.class);
        abandon.setAccessible(true);
        abandon.invoke(installer, Integer.valueOf(sessionId));
    }

    private static void fail(Throwable t) {
        out("INSTALL_FAILED: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        t.printStackTrace(System.err);
        System.err.flush();
        PackageInstaller installer = sInstaller;
        int sessionId = sSessionId;
        if (installer != null && sessionId >= 0) {
            try {
                abandonSession(installer, sessionId);
            } catch (Throwable ignored) {
                // 会话可能已经提交或已失效，忽略清理异常
            }
        }
        System.exit(1);
    }

    private static void out(String message) {
        System.out.println(message);
        System.out.flush();
    }

    private static void closeQuietly(Closeable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Throwable ignored) {
                // 忽略关闭异常
            }
        }
    }
}


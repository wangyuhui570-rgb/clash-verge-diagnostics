package com.follow.clash.plugins

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Base64
import com.follow.clash.update.DeltaFormat
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

private const val channelBase =
    "https://github.com/wangyuhui570-rgb/clash-verge-diagnostics/releases/download/android-diagnostics-channel/"
private const val channelPublicKey =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELNzarbceogJ16aDXgC6oJ+NJJMhQ0tiMPkI1Cv8KzI8/k66+0CxrbIcG5sWNnWLNO3grd0xcT0VtrQtAro8cpQ=="
private const val installResultAction = "com.follow.clash.DIAGNOSTICS_DELTA_RESULT"
private const val expectedSession = "expected_session_id"
private const val channelId = "flclash_diagnostics/delta"

class DeltaUpdatePlugin : FlutterPlugin, ActivityAware, MethodChannel.MethodCallHandler {
    private lateinit var context: Context
    private lateinit var channel: MethodChannel
    private val main = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean()
    private var activity: Activity? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, channelId)
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        executor.shutdownNow()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)

    override fun onDetachedFromActivity() {
        activity = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "installDelta" -> runUpdate(result)
            "openInstallPermission" -> {
                val current = activity
                if (Build.VERSION.SDK_INT < 26 || current == null) {
                    result.success(false)
                    return
                }
                val intent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}"),
                )
                result.success(runCatching { current.startActivity(intent) }.isSuccess)
            }
            else -> result.notImplemented()
        }
    }

    private fun runUpdate(result: MethodChannel.Result) {
        if (!busy.compareAndSet(false, true)) {
            result.success("busy")
            return
        }
        executor.execute {
            try {
                val outcome = prepareUpdate { sessionId, callback ->
                    main.post {
                        val foreground = activity
                        if (foreground == null || !foreground.hasWindowFocus()) {
                            abandon(sessionId)
                            complete(result, "openApp")
                        } else {
                            InstallHandoff.pending = InstallHandoff.Request(
                                sessionId,
                                { activity },
                                { status -> complete(result, status) },
                            )
                            try {
                                context.packageManager.packageInstaller.openSession(sessionId).use {
                                    it.commit(callback.intentSender)
                                }
                                main.postDelayed({
                                    if (InstallHandoff.pending?.sessionId == sessionId) {
                                        InstallHandoff.pending = null
                                        abandon(sessionId)
                                        complete(result, "installFailed")
                                    }
                                }, 90_000)
                            } catch (_: Exception) {
                                InstallHandoff.pending = null
                                abandon(sessionId)
                                complete(result, "installFailed")
                            }
                        }
                    }
                }
                if (outcome != null) main.post { complete(result, outcome) }
            } catch (_: Exception) {
                main.post { complete(result, "verificationFailed") }
            }
        }
    }

    private fun complete(result: MethodChannel.Result, outcome: String) {
        busy.set(false)
        result.success(outcome)
    }

    private fun abandon(sessionId: Int) {
        runCatching { context.packageManager.packageInstaller.abandonSession(sessionId) }
    }

    private fun prepareUpdate(schedule: (Int, PendingIntent) -> Unit): String? {
        val manager = context.packageManager
        val packageName = context.packageName
        val signingFlag = if (Build.VERSION.SDK_INT >= 28)
            PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val current = manager.getPackageInfo(packageName, signingFlag)
        if (!current.applicationInfo?.splitSourceDirs.isNullOrEmpty()) return "noMatchingDelta"
        val manifestBytes = ByteArrayOutputStream()
        try {
            download(URI(channelBase + "android-delta.manifest"), manifestBytes, DeltaFormat.maxManifestBytes)
        } catch (_: NoAssetException) {
            return "noDelta"
        }
        val manifest = DeltaFormat.verifyManifest(manifestBytes.toByteArray(), channelPublicKey) {
            Base64.decode(it, Base64.NO_WRAP)
        }
        require(manifest.packageName == packageName)
        val currentVersion = version(current)
        if (manifest.targetVersion <= currentVersion) return "noDelta"
        if (manifest.baseVersion != currentVersion) return "noMatchingDelta"
        val base = File(context.applicationInfo.sourceDir)
        if (base.length() != manifest.baseSize || DeltaFormat.sha256(base) != manifest.baseSha)
            return "noMatchingDelta"
        if (Build.VERSION.SDK_INT >= 26 && !manager.canRequestPackageInstalls()) return "permission"
        val patch = File.createTempFile("delta-", ".fcd", context.cacheDir)
        val target = File.createTempFile("delta-", ".apk", context.cacheDir)
        try {
            download(URI(channelBase + manifest.patchName), patch.outputStream(), manifest.patchSize)
            require(patch.length() == manifest.patchSize && DeltaFormat.sha256(patch) == manifest.patchSha)
            target.outputStream().buffered().use { out ->
                patch.inputStream().use { DeltaFormat.apply(base, it, out, manifest.targetSize) }
            }
            require(target.length() == manifest.targetSize && DeltaFormat.sha256(target) == manifest.targetSha)
            val archive = requireNotNull(manager.getPackageArchiveInfo(target.absolutePath, signingFlag))
            require(archive.packageName == packageName && version(archive) == manifest.targetVersion)
            require(signers(current).isNotEmpty() && signers(current) == signers(archive))
            val installer = manager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setAppPackageName(packageName)
            params.setSize(target.length())
            if (Build.VERSION.SDK_INT >= 31)
                params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            val sessionId = installer.createSession(params)
            try {
                installer.openSession(sessionId).use { session ->
                    session.openWrite("base.apk", 0, target.length()).use { output ->
                        target.inputStream().use { it.copyTo(output) }
                        session.fsync(output)
                    }
                }
                val intent = Intent(context, DeltaInstallReceiver::class.java)
                    .setAction(installResultAction)
                    .putExtra(expectedSession, sessionId)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
                val callback = PendingIntent.getBroadcast(context, sessionId, intent, flags)
                schedule(sessionId, callback)
            } catch (failure: Exception) {
                abandon(sessionId)
                throw failure
            }
        } finally {
            patch.delete()
            target.delete()
        }
        return null
    }

    @Suppress("DEPRECATION")
    private fun version(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signers(info: PackageInfo): Set<String> =
        (if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures)
            ?.map { Base64.encodeToString(it.toByteArray(), Base64.NO_WRAP) }?.toSet().orEmpty()

    private fun download(initial: URI, output: OutputStream, maximum: Long) {
        output.use { sink ->
            var next = initial
            val start = android.os.SystemClock.elapsedRealtime()
            repeat(7) {
                require(next.scheme == "https" && next.userInfo == null && next.port == -1)
                require(
                    (next.host == "github.com" &&
                        next.rawPath.startsWith(URI(channelBase).rawPath)) ||
                        next.host == "release-assets.githubusercontent.com" ||
                        next.host == "objects.githubusercontent.com",
                )
                val connection = next.toURL().openConnection() as HttpsURLConnection
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 8000
                connection.readTimeout = 12000
                connection.setRequestProperty("Accept-Encoding", "identity")
                try {
                    when (connection.responseCode) {
                        301, 302, 303, 307, 308 -> {
                            next = next.resolve(requireNotNull(connection.getHeaderField("Location")))
                        }
                        404 -> throw NoAssetException()
                        200 -> {
                            val advertised = connection.getHeaderField("Content-Length")?.toLongOrNull()
                            require(advertised == null || advertised in 1..maximum)
                            connection.inputStream.use { input ->
                                val buffer = ByteArray(64 * 1024)
                                var readTotal = 0L
                                while (true) {
                                    require(android.os.SystemClock.elapsedRealtime() - start < 120_000)
                                    val read = input.read(buffer)
                                    if (read == -1) break
                                    readTotal += read
                                    require(readTotal <= maximum)
                                    sink.write(buffer, 0, read)
                                }
                                require(readTotal > 0)
                            }
                            return
                        }
                        else -> error("update source unavailable")
                    }
                } finally {
                    connection.disconnect()
                }
            }
            error("too many redirects")
        }
    }

    private class NoAssetException : Exception()
}

private object InstallHandoff {
    data class Request(
        val sessionId: Int,
        val activity: () -> Activity?,
        val report: (String) -> Unit,
    )

    var pending: Request? = null
}

class DeltaInstallReceiver : BroadcastReceiver() {
    @Suppress("DEPRECATION")
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != installResultAction) return
        val request = InstallHandoff.pending ?: return
        if (intent.getIntExtra(expectedSession, -1) != request.sessionId ||
            intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1) != request.sessionId
        ) return
        InstallHandoff.pending = null
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            val confirmation = if (Build.VERSION.SDK_INT >= 33)
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            else intent.getParcelableExtra(Intent.EXTRA_INTENT) as? Intent
            val activity = request.activity()
            if (confirmation != null && activity != null && activity.hasWindowFocus() &&
                runCatching { activity.startActivity(confirmation) }.isSuccess
            ) {
                request.report("confirmInstall")
                return
            }
        }
        runCatching { context.packageManager.packageInstaller.abandonSession(request.sessionId) }
        request.report(if (status == PackageInstaller.STATUS_SUCCESS) "installed" else "installFailed")
    }
}
